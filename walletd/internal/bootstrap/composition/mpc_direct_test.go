package composition

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func directMPC(t *testing.T, f *peerPairFixture, a *testMPCOperation, url string) *transport.DirectWebSocketTransport {
	t.Helper()
	client, e := transport.NewDirectWebSocketTransport(mpcGate(t, f.a, a), f.a.provider, map[string]string{"policy": url}, f.pair, "policy")
	if e != nil {
		t.Fatal(e)
	}
	return client
}
func TestMPCDirectOpenRealPinAndAck(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	other, _ := stageMPCWallet(t, f, "second-wallet", strings.Repeat("e", 64))
	op.additional = other
	admitted := make(chan m.Record, 2)
	finish := make(chan struct{})
	server := serveMPC(t, f, mpcGate(t, f.b, op), func(ctx context.Context, r m.Record, _ *transport.Connection) {
		admitted <- r
		select {
		case <-finish:
		case <-ctx.Done():
		}
	})
	defer close(finish)
	local := directMPC(t, f, op, "https://"+server.Address())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	changed := d
	changed.Scope.Operation.WalletCreationID = "swapped"
	if c, e := local.Open(ctx, changed); e == nil || c != nil {
		t.Fatal("descriptor substitution admitted")
	}
	c, e := local.Open(ctx, d)
	if e != nil {
		t.Fatal("open", e)
	}
	defer c.Close()
	select {
	case r := <-admitted:
		if r.Descriptor != d || r.State != m.Authenticated {
			t.Fatal("wrong remote session")
		}
	case <-ctx.Done():
		t.Fatal("missing remote handoff")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		r := recordFor(t, h, d.Scope.SessionID)
		if r.State != m.Authenticated || r.Version != 3 {
			t.Fatal("state", r.State, r.Version)
		}
	}
	if c.Descriptor() != d || c.Context().Err() != nil {
		t.Fatal("invalid returned connection")
	}
	if second, e := local.Open(ctx, d); e == nil || second != nil {
		t.Fatal("duplicate handler")
	}
	// The first socket remains open on the same A/B instances while another
	// wallet obtains its own lease, signed Ack and simultaneous connection.
	parallel, e := local.Open(ctx, other)
	if e != nil {
		t.Fatal("independent wallet", e)
	}
	defer parallel.Close()
	select {
	case r := <-admitted:
		if r.Descriptor != other {
			t.Fatal("wallets crossed")
		}
	case <-ctx.Done():
		t.Fatal("missing second handoff")
	}
	if c.Context().Err() != nil || recordFor(t, f.a, d.Scope.SessionID).State != m.Authenticated {
		t.Fatal("first wallet displaced")
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	if recordFor(t, f.a, d.Scope.SessionID).State != m.Unknown {
		t.Fatal("close claimed known outcome")
	}
}

type ackFault struct {
	mode     string
	requests atomic.Int32
	gate     *app.Gate
	stale    []byte
}

func (f *ackFault) ServeMPC(_ context.Context, w http.ResponseWriter, r *http.Request, stmt peer.CertificateStatement) {
	f.requests.Add(1)
	if f.mode == "redirect" {
		http.Redirect(w, r, transport.SessionPath+"redirect", 307)
		return
	}
	data := f.stale
	if f.mode == "signature" {
		codec, _ := canonicalcbor.New()
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Wallet-MPC-Open"))
		proof, e := codec.DecodeSignedPeerEnvelope(raw)
		if e != nil {
			return
		}
		rec, e := f.gate.PolicyBegin(r.Context(), stmt.PairingID, proof.Message.Replay.SessionID, stmt, proof)
		if e != nil {
			return
		}
		ack, e := f.gate.Proof(r.Context(), stmt.PairingID, rec)
		if e != nil {
			return
		}
		ack.Signature[0] ^= 1
		data, _ = codec.EncodeSignedPeerEnvelope(ack)
	}
	// Independent, deliberately faulty RFC6455 peer, using the same real mTLS
	// listener. Only the test fixture may emit an invalid/missing protocol or Ack.
	conn, rw, e := w.(http.Hijacker).Hijack()
	if e != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	if f.mode != "subprotocol" {
		fmt.Fprintf(rw, "Sec-WebSocket-Protocol: %s\r\n", transport.Subprotocol)
	}
	fmt.Fprint(rw, "\r\n")
	if len(data) > 0 {
		rw.Write([]byte{0x82, 126})
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(data)))
		rw.Write(size[:])
		rw.Write(data)
	}
	rw.Flush()
}
func TestMPCDirectOpenRejectsInvalidPeerAndAck(t *testing.T) {
	f := pairedPeerPair(t)
	for i, mode := range []string{"pin", "redirect", "subprotocol", "signature", "lost", "scope"} {
		t.Run(mode, func(t *testing.T) {
			b := boundWallet(t, f, core.WalletID("wallet-"+mode))
			codec, _ := canonicalcbor.NewPairingCodec()
			hash, _ := codec.HashWalletBinding(b)
			now := identity.MessageTime(time.Now().UnixMilli())
			d := m.Descriptor{Scope: m.Scope{ProtocolVersion: 1, ProtocolID: b.ProtocolID, Environment: b.Environment, WalletID: b.WalletID, KeyRef: b.KeyRef, SessionID: strings.Repeat(fmt.Sprintf("%x", i+1), 64), WalletBindingHash: hash, WalletBindingVersion: b.Version, ParticipantSet: b.ParticipantSet, Operation: m.OperationContext{Kind: m.Keygen, WalletCreationID: "create", OwnerCommandHash: identity.MessageDigest{1}}}, Local: m.Participant{Device: b.Devices.Local, PartyID: b.LocalPartyID}, Policy: m.Participant{Device: b.Devices.Policy, PartyID: b.PolicyPartyID}, Coordinator: b.Devices.Local.Instance, CreatedAt: now, ExpiresAt: now + 60000}
			ctx := context.Background()
			for _, h := range []*pairingHTTP{f.a, f.b} {
				if e := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					_, e := tx.MPCSessions().Create(tx.Context(), d, d.ExpiresAt)
					return e
				}); e != nil {
					t.Fatal(e)
				}
			}
			op := &testMPCOperation{approved: d}
			fault := &ackFault{mode: mode, gate: mpcGate(t, f.b, op)}
			if mode == "scope" {
				// Valid Policy signature, but over another independently authorized session.
				other, _ := stageMPCWallet(t, f, "other-ack-wallet", strings.Repeat("f", 64))
				old := recordFor(t, f.b, other.Scope.SessionID)
				next, e := old.Advance(m.Opening, m.NoFailure, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
				if e != nil {
					t.Fatal(e)
				}
				if e = f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), old, next) }); e != nil {
					t.Fatal(e)
				}
				ack, e := f.b.provider.(app.Trust).SignMPCHandshake(ctx, f.pair, next, true)
				if e != nil {
					t.Fatal(e)
				}
				codec, _ := canonicalcbor.New()
				fault.stale, e = codec.EncodeSignedPeerEnvelope(ack)
				if e != nil {
					t.Fatal(e)
				}
			}
			var url string
			if mode == "pin" {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fault.requests.Add(1) }))
				defer srv.Close()
				url = srv.URL
			} else {
				pc, _ := canonicalcbor.NewPeeringCodec()
				id, _ := canonicalcbor.New()
				srv, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, pc, id, fault)
				if e != nil {
					t.Fatal(e)
				}
				defer srv.Close(ctx)
				url = "https://" + srv.Address()
			}
			local := directMPC(t, f, op, url)
			if link, e := local.Open(ctx, d); e == nil || link != nil {
				t.Fatal("invalid open succeeded")
			}
			want := int32(1)
			if mode == "pin" {
				want = 0
			}
			if fault.requests.Load() != want {
				t.Fatal("unexpected requests", fault.requests.Load())
			}
			if recordFor(t, f.a, d.Scope.SessionID).State != m.Unknown {
				t.Fatal("uncertain handshake released slot")
			}
		})
	}
}

func TestMPCIndependentWalletsRaceToOpen(t *testing.T) {
	f := pairedPeerPair(t)
	one, op := stageMPCPair(t, f)
	two, _ := stageMPCWallet(t, f, "race-second", strings.Repeat("c", 64))
	op.additional = two
	remote := make(chan error, 2)
	server := serveMPC(t, f, mpcGate(t, f.b, op), func(ctx context.Context, _ m.Record, c *transport.Connection) {
		_, e := c.Run(ctx, transcriptProtocol{role: core.RolePolicy})
		if closeErr := c.Close(); e == nil {
			e = closeErr
		}
		remote <- e
	})
	local := directMPC(t, f, op, "https://"+server.Address())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	start := make(chan struct{})
	results := make(chan error, 2)
	opened := make(chan error, 2)
	run := make(chan struct{})
	for _, d := range []m.Descriptor{one, two} {
		go func() {
			<-start
			c, e := local.Open(ctx, d)
			opened <- e
			if e == nil {
				select {
				case <-run:
					_, e = c.Run(ctx, transcriptProtocol{role: core.RoleLocal})
				case <-ctx.Done():
					e = ctx.Err()
				}
				_ = c.Close()
			}
			results <- e
		}()
	}
	close(start)
	for range 2 {
		if e := <-opened; e != nil {
			t.Errorf("independent admission: %v", e)
		}
	}
	close(run)
	if t.Failed() {
		cancel()
		for range 2 {
			<-results
		}
		return
	}
	for range 2 {
		if e := <-results; e != nil {
			t.Fatal("independent Local transcript", e)
		}
		if e := <-remote; e != nil {
			t.Fatal("independent Policy transcript", e)
		}
	}
	var previous identity.MessageDigest
	for _, d := range []m.Descriptor{one, two} {
		a := recordFor(t, f.a, d.Scope.SessionID)
		b := recordFor(t, f.b, d.Scope.SessionID)
		if a.State != m.Completed || b.State != m.Completed || a.OutcomeHash != b.OutcomeHash || a.OutcomeHash == previous {
			t.Fatal("wallet transcripts failed isolation")
		}
		previous = a.OutcomeHash
	}
}
