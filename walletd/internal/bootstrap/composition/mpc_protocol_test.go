package composition

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"testing"
	"time"
)

// Each next message commits all earlier bytes, acknowledging the peer's
// broadcast in the two-party set. No algorithm or authorizer substitute is
// reachable from a non-test binary.
type transcriptProtocol struct {
	role core.NodeRole
}

func (p transcriptProtocol) Execute(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	transcript := sha256.Sum256([]byte(d.Scope.SessionID))
	for i := 1; i <= 5; i++ {
		sender := d.Local
		if i%2 == 0 {
			sender = d.Policy
		}
		meta := m.Round{Number: uint64(i), Type: "test-round", ID: fmt.Sprintf("message-%d", i), Broadcast: i == 2 || i == 3}
		material := append([]byte(fmt.Sprintf("PUBLIC-CANARY/round-%d/%t/", i, meta.Broadcast)), transcript[:]...)
		if sender.Device.Role == p.role {
			if err := io.Send(ctx, meta, material); err != nil {
				return mpc.Result{}, err
			}
		} else {
			msg, err := io.Receive(ctx)
			if err != nil {
				return mpc.Result{}, err
			}
			h := msg.Header
			payload := msg.PayloadBytes()
			msg.Destroy()
			valid := h.Scope == d.Scope && h.Sender == sender.Sender() && h.Round == meta.Number && h.MessageID == meta.ID && h.MessageType == meta.Type && h.Broadcast == meta.Broadcast && bytes.Equal(payload, material)
			clear(payload)
			if !valid {
				return mpc.Result{State: m.Aborted, Evidence: sha256.Sum256([]byte("explicit fake protocol rejection"))}, nil
			}
		}
		transcript = sha256.Sum256(material)
		clear(material)

	}
	return mpc.Result{State: m.Completed, Evidence: transcript}, nil
}
func TestMPCRealMultiRoundProtocol(t *testing.T) {
	f := pairedPeerPair(t)
	d, auth := stageMPCPair(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	type outcome struct {
		result mpc.Result
		err    error
	}
	peerDone := make(chan outcome, 1)
	release := make(chan struct{})
	defer close(release)
	server := serveMPC(t, f, mpcGate(t, f.b, auth), func(ctx context.Context, r m.Record, link *transport.Connection) {
		result, e := link.Run(ctx, transcriptProtocol{role: core.RolePolicy})
		peerDone <- outcome{result, e}
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	conn, e := directMPC(t, f, auth, "https://"+server.Address()).Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	local, e := conn.Run(ctx, transcriptProtocol{role: core.RoleLocal})
	if e != nil || local.State != m.Completed {
		t.Fatal("local protocol", e, local.State)
	}
	select {
	case peer := <-peerDone:
		if peer.err != nil || peer.result != local {
			t.Fatal("peer protocol", peer.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, node := range []*pairingHTTP{f.a, f.b} {
		r := recordFor(t, node, d.Scope.SessionID)
		if r.State != m.Completed || r.OutcomeHash != local.Evidence || r.Version != 5 {
			t.Fatal("result not committed")
		}
	}
	if _, e = conn.Run(ctx, transcriptProtocol{role: core.RoleLocal}); e == nil {
		t.Fatal("reused handler")
	}
}

type protocolFunc func(context.Context, m.Descriptor, mpc.MessageIO) (mpc.Result, error)

func (f protocolFunc) Execute(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	return f(ctx, d, io)
}
func TestMPCGracefulCloseDrainsFinalFrame(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	letRead := make(chan struct{})
	result := make(chan error, 1)
	evidence := sha256.Sum256([]byte("verified-test-conclusion"))
	server := serveMPC(t, f, mpcGate(t, f.b, op), func(ctx context.Context, _ m.Record, c *transport.Connection) {
		_, e := c.Run(ctx, protocolFunc(func(ctx context.Context, _ m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
			select {
			case <-letRead:
			case <-ctx.Done():
				return mpc.Result{}, ctx.Err()
			}
			env, e := io.Receive(ctx)
			if e != nil {
				return mpc.Result{}, e
			}
			defer env.Destroy()
			if !bytes.Equal(env.PayloadBytes(), []byte("last verified value")) {
				return mpc.Result{}, core.ErrScopeMismatch
			}
			return mpc.Result{State: m.Completed, Evidence: evidence}, nil
		}))
		result <- e
	})
	c, e := directMPC(t, f, op, "https://"+server.Address()).Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	_, e = c.Run(ctx, protocolFunc(func(ctx context.Context, _ m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
		if e := io.Send(ctx, m.Round{Number: 1, Type: "final", ID: "last"}, []byte("last verified value")); e != nil {
			return mpc.Result{}, e
		}
		return mpc.Result{State: m.Completed, Evidence: evidence}, nil
	}))
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	close(letRead)
	select {
	case e = <-result:
		if e != nil {
			t.Fatal("final frame lost at close", e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if recordFor(t, f.b, d.Scope.SessionID).State != m.Completed {
		t.Fatal("remote completion lost")
	}
}

func TestMPCProtocolRejectsAuthenticOutOfOrderMessage(t *testing.T) {
	f := pairedPeerPair(t)
	d, auth := stageMPCPair(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	peerDone := make(chan error, 1)
	hold := make(chan struct{})
	defer close(hold)
	server := serveMPC(t, f, mpcGate(t, f.b, auth), func(ctx context.Context, _ m.Record, c *transport.Connection) {
		_, err := c.Run(ctx, protocolFunc(func(ctx context.Context, _ m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
			if e := io.Send(ctx, m.Round{Number: 3, Type: "future", ID: "third"}, []byte("signed-but-out-of-order")); e != nil {
				return mpc.Result{}, e
			}
			select {
			case <-hold:
			case <-ctx.Done():
			}
			return mpc.Result{}, core.ErrInvalidTransition
		}))
		peerDone <- err
	})
	c, e := directMPC(t, f, auth, "https://"+server.Address()).Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	res, e := c.Run(ctx, protocolFunc(func(ctx context.Context, _ m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
		msg, e := io.Receive(ctx)
		if e != nil {
			return mpc.Result{}, e
		}
		defer msg.Destroy()
		if msg.Header.Round != 1 {
			return mpc.Result{State: m.Aborted, Evidence: sha256.Sum256(msg.Signature[:])}, nil
		}
		return mpc.Result{}, core.ErrInvalidTransition
	}))
	if e != nil || res.State != m.Aborted || recordFor(t, f.a, d.Scope.SessionID).Failure != m.ProtocolAborted {
		t.Fatal("protocol order incorrectly accepted", e)
	}
	select {
	case err := <-peerDone:
		if err == nil || recordFor(t, f.b, d.Scope.SessionID).State != m.Unknown {
			t.Fatal("remote execution survived protocol abort", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestMPCSerialSignUsesFreshExecutionOnSameConfig(t *testing.T) {
	f := pairedPeerPair(t)
	binding := boundWallet(t, f, "serial-sign")
	raw, pop, _ := mpcManifest(t, f, binding, 1, [32]byte{})
	if code, _, out := installMPCPolicy(t, f, f.pair, binding, 1, raw, pop, "sign-policy"); code != 200 {
		t.Fatal(code, string(out))
	}
	codec, _ := canonicalcbor.NewPairingCodec()
	bh, _ := codec.HashWalletBinding(binding)
	now := identity.MessageTime(time.Now().UnixMilli())
	first := m.Descriptor{Scope: m.Scope{ProtocolVersion: 1, ProtocolID: binding.ProtocolID, Environment: binding.Environment, WalletID: binding.WalletID, KeyRef: binding.KeyRef, SessionID: strings.Repeat("1", 64), WalletBindingHash: bh, WalletBindingVersion: binding.Version, ParticipantSet: binding.ParticipantSet, Operation: m.OperationContext{Kind: m.Sign, RequestID: "R1", PlanHash: identity.MessageDigest{1}, ActiveConfigID: "C1", AuthorizationKind: signing.AuthorizationAgent, RequestProofHash: identity.MessageDigest{2}, AuthorizationReceiptHash: identity.MessageDigest{3}}}, Local: m.Participant{Device: binding.Devices.Local, PartyID: binding.LocalPartyID}, Policy: m.Participant{Device: binding.Devices.Policy, PartyID: binding.PolicyPartyID}, Coordinator: binding.Devices.Local.Instance, CreatedAt: now, ExpiresAt: now + 120000}
	second := first
	second.Scope.SessionID = strings.Repeat("2", 64)
	second.Scope.Operation.RequestID = "R2"
	second.Scope.Operation.PlanHash[0]++
	approved := &testMPCOperation{approved: first, additional: second}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	bGate := mpcGate(t, f.b, approved)
	aGate := mpcGate(t, f.a, approved)
	previous := make(chan []byte, 1)
	done := make(chan error, 1)
	handler := func(role core.NodeRole, link mpc.SessionConnection) error {
		desc := link.Descriptor()
		_, e := link.Run(ctx, protocolFunc(func(call context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
			var ephemeral [32]byte
			if _, e := rand.Read(ephemeral[:]); e != nil {
				return mpc.Result{}, e
			}
			defer clear(ephemeral[:])
			// Publish a public commitment only. It differs for every handler/session.
			own := sha256.Sum256(ephemeral[:])
			if role == core.RoleLocal && desc == first {
				env, e := aGate.SealRound(call, f.pair, recordFor(t, f.a, d.Scope.SessionID), m.Round{Number: 1, ID: "old", Type: "commit"}, own[:])
				if e != nil {
					return mpc.Result{}, e
				}
				wire, e := aGate.EncodeRound(env)
				env.Destroy()
				if e != nil {
					return mpc.Result{}, e
				}
				previous <- wire
			}
			if role == core.RolePolicy && desc == second {
				old := <-previous
				defer clear(old)
				if _, _, e := bGate.Inbound(call, f.pair, recordFor(t, f.b, d.Scope.SessionID), old); e == nil {
					return mpc.Result{}, core.ErrScopeMismatch
				}
			}
			if e := io.Send(call, m.Round{Number: 1, ID: "commit", Type: "public", Broadcast: true}, own[:]); e != nil {
				return mpc.Result{}, e
			}
			msg, e := io.Receive(call)
			if e != nil {
				return mpc.Result{}, e
			}
			defer msg.Destroy()
			other := msg.PayloadBytes()
			defer clear(other)
			if len(other) != 32 || bytes.Equal(other, own[:]) {
				return mpc.Result{}, core.ErrScopeMismatch
			}
			var pair [64]byte
			if role == core.RoleLocal {
				copy(pair[:32], own[:])
				copy(pair[32:], other)
			} else {
				copy(pair[:32], other)
				copy(pair[32:], own[:])
			}
			return mpc.Result{State: m.Completed, Evidence: sha256.Sum256(pair[:])}, nil
		}))
		return e
	}
	server := serveMPC(t, f, bGate, func(_ context.Context, _ m.Record, c *transport.Connection) {
		e := handler(core.RolePolicy, c)
		closeErr := c.Close()
		if e == nil {
			e = closeErr
		}
		done <- e
	})
	local := directMPC(t, f, approved, "https://"+server.Address())
	var prev identity.MessageDigest
	for _, d := range []m.Descriptor{first, second} {
		for _, node := range []*pairingHTTP{f.a, f.b} {
			if e := node.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				_, e := tx.MPCSessions().Create(tx.Context(), d, d.ExpiresAt)
				return e
			}); e != nil {
				t.Fatal(e)
			}
		}
		link, e := local.Open(ctx, d)
		if e != nil {
			t.Fatal(e)
		}
		if e = handler(core.RoleLocal, link); e != nil {
			t.Fatal(e)
		}
		if e = link.Close(); e != nil {
			t.Fatal(e)
		}
		select {
		case e = <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		a := recordFor(t, f.a, d.Scope.SessionID)
		b := recordFor(t, f.b, d.Scope.SessionID)
		if a.State != m.Completed || b.State != m.Completed || a.OutcomeHash != b.OutcomeHash || a.OutcomeHash == prev {
			t.Fatal("serial handler/result reuse")
		}
		prev = a.OutcomeHash
	}
}
