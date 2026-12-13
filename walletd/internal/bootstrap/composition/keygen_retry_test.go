package composition

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	pairapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only the evidence source is replaced. The Owner and both Device
// signatures, session history, replay guard and transaction are real.
type creationEvidenceFixture struct {
	intent        model.KeygenRetryIntent
	local, policy identity.SignedPeerEnvelope
	candidateOnB  bool
}

func (f *creationEvidenceFixture) Retirement(context.Context, storage.TxPorts, m.Record) (storage.KeygenRetirement, error) {
	if f.candidateOnB {
		return storage.KeygenRetirement{}, core.ErrWalletCreationUncertain
	}
	return storage.KeygenRetirement{Nomination: f.intent.Nomination(), Local: f.local, Policy: f.policy}, nil
}

func finishTestKeygen(t *testing.T, h *pairingHTTP, d m.Descriptor, state m.State) m.Record {
	t.Helper()
	run := testRunning(t, h, d.Scope.SessionID)
	failure := m.ProtocolAborted
	outcome := identity.MessageDigest{9}
	if state == m.Unknown {
		failure = m.ProtocolUnknown
		outcome = identity.MessageDigest{}
	} else if state == m.Completed {
		failure = m.NoFailure
	}
	terminal, e := run.Advance(state, failure, outcome, identity.MessageTime(time.Now().UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	if e = h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), run, terminal) }); e != nil {
		t.Fatal(e)
	}
	return terminal
}

func retiredProof(t *testing.T, h *pairingHTTP, lease secret.InstanceUnlockLease, r m.Record, proposal identity.MessageDigest) identity.SignedPeerEnvelope {
	t.Helper()
	ctx := context.Background()
	dev, e := h.f.keys.Devices().Open(ctx, lease)
	if e != nil {
		t.Fatal(e)
	}
	defer dev.Destroy()
	msg, e := m.KeygenRetirementMessage(r, h.f.cfg.NodeRole, proposal, identity.MessageTime(time.Now().UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	proof, e := dev.SignPeerEnvelope(ctx, msg)
	if e != nil {
		t.Fatal(e)
	}
	return proof
}

func signedKeygenQuery(t *testing.T, h *pairingHTTP, q model.Command, action identity.APIAction) model.OwnerRequest {
	t.Helper()
	codec, _ := canonicalcbor.NewPeeringCodec()
	hash, e := codec.HashPeerCommand(q)
	if e != nil {
		t.Fatal(e)
	}
	return model.OwnerRequest{Body: q, Proof: pairingProofIssued(t, h.s, h.f, action, string(q.OperationID), hash, time.Now())}
}

func retryCommand(t *testing.T, h *pairingHTTP, pid string, r m.Record, next string, op core.OperationID) (model.Command, model.KeygenRetryIntent) {
	t.Helper()
	i := model.KeygenRetryIntent{PreviousID: r.Descriptor.Scope.SessionID, PreviousDescriptor: r.DescriptorHash, NextID: next, ValidFrom: identity.MessageTime(time.Now().UnixMilli()), ValidUntil: identity.MessageTime(time.Now().Add(time.Minute).UnixMilli()), CreationID: r.Descriptor.Scope.Operation.WalletCreationID}
	raw, e := i.Encode()
	if e != nil {
		t.Fatal(e)
	}
	return model.Command{Action: model.KeygenReauthorize, Instance: h.f.cfg.InstanceID, Environment: r.Descriptor.Scope.Environment, PairingID: pid, OperationID: op, WalletID: r.Descriptor.Scope.WalletID, Version: r.Descriptor.Scope.WalletBindingVersion, Payload: raw}, i
}

func TestOwnerKeygenCandidateOnBBlocksFreshOwnerCommand(t *testing.T) {
	f := pairedPeerPair(t)
	d, _ := stageMPCPair(t, f)
	a := finishTestKeygen(t, f.a, d, m.Unknown)
	finishTestKeygen(t, f.b, d, m.Completed)
	first := model.Command{Action: model.KeygenInspect, Environment: d.Scope.Environment, Instance: d.Local.Device.Instance, PairingID: f.pair, OperationID: "asymmetric-owner-status", WalletID: d.Scope.WalletID, Version: d.Scope.WalletBindingVersion, Profile: "policy", Payload: []byte(d.Scope.Operation.WalletCreationID)}
	code, observed, _ := peerOwnerCall(t, f.a, first, identity.ActionOwnerKeygenRead)
	var both, remote ownerKeygenView
	if code != 200 || json.Unmarshal(observed.Payload, &both) != nil || both.Policy == nil || json.Unmarshal(both.Policy.Result.Payload, &remote) != nil || both.Latest == nil || remote.Latest == nil || both.Latest.State != m.Unknown || remote.Latest.State != m.Completed || both.NextAction != "RECONCILE_CREATION" {
		t.Fatal("asymmetric outcome treated as wallet success or retry permission", code)
	}
	q, _ := retryCommand(t, f.a, f.pair, a, strings.Repeat("c", 64), "candidate-retry")
	if code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionOwnerKeygenReauthorize); code == 200 {
		t.Fatal("default composition issued a retry grant")
	}
	authority := &creationEvidenceFixture{candidateOnB: true}
	engine := controlledKeygenRecovery(t, f.a.s, f.a.f, newEntropySource(), time.Now, authority)
	lease := pairingUnlock(t, f.a.f)
	_, e := engine.OwnerControl(context.Background(), lease, signedKeygenQuery(t, f.a, q, identity.ActionOwnerKeygenReauthorize))
	if !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("candidate did not block Owner command", e)
	}
	inspect := q
	inspect.Action = model.KeygenInspect
	inspect.OperationID = "candidate-status"
	inspect.Payload = []byte(d.Scope.Operation.WalletCreationID)
	out, e := engine.OwnerControl(context.Background(), lease, signedKeygenQuery(t, f.a, inspect, identity.ActionOwnerKeygenRead))
	var view ownerKeygenView
	if e != nil || json.Unmarshal(out.Payload, &view) != nil || view.NextAction != "RECONCILE_CREATION" {
		t.Fatal("premature approval prompt", e)
	}
	if e = f.a.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		_, e := tx.MPCSessions().KeygenRetry(tx.Context(), d.Scope.SessionID)
		return e
	}); !errors.Is(e, core.ErrNotFound) {
		t.Fatal("persisted an unsafe grant", e)
	}
}

func TestOwnerKeygenBilateralRetirementAuthorizesOneNamedAttempt(t *testing.T) {
	t.Run("both_started", func(t *testing.T) { testOwnerRetry(t, true) })
	t.Run("only_local_started", func(t *testing.T) { testOwnerRetry(t, false) })
}
func testOwnerRetry(t *testing.T, policyStarted bool) {
	f := pairedPeerPair(t)
	d, _ := stageMPCPair(t, f)
	ctx := context.Background()
	a := finishTestKeygen(t, f.a, d, m.Unknown)
	var b m.Record
	if policyStarted {
		b = finishTestKeygen(t, f.b, d, m.Aborted)
	} else {
		b = recordFor(t, f.b, d.Scope.SessionID)
		for _, state := range []m.State{m.Opening, m.Authenticated, m.Unknown} {
			reason := m.NoFailure
			if state == m.Unknown {
				reason = m.DeliveryUnknown
			}
			next, e := b.Advance(state, reason, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
			if e != nil {
				t.Fatal(e)
			}
			if e = f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), b, next) }); e != nil {
				t.Fatal(e)
			}
			b = next
		}
	}
	al, bl := pairingUnlock(t, f.a.f), pairingUnlock(t, f.b.f)
	q, intent := retryCommand(t, f.a, f.pair, a, strings.Repeat("b", 64), "grant-a")
	nomination, _ := intent.Nomination().Hash()
	proofs := &creationEvidenceFixture{intent: intent, local: retiredProof(t, f.a, al, a, nomination), policy: retiredProof(t, f.b, bl, b, nomination)}
	aEngine := controlledKeygenRecovery(t, f.a.s, f.a.f, newEntropySource(), time.Now, proofs)
	bEngine := controlledKeygenRecovery(t, f.b.s, f.b.f, newEntropySource(), time.Now, proofs)
	// The verified creation service publishes in the disposition transaction;
	// neither an online Owner nor a polling read is needed for the event.
	for _, node := range []struct {
		h      *pairingHTTP
		engine *pairapp.Sessions
		record m.Record
	}{{f.a, aEngine, a}, {f.b, bEngine, b}} {
		if e := node.h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if e := node.engine.PublishKeygenRetryReady(tx.Context(), tx, node.record); e != nil {
				return e
			}
			return node.engine.PublishKeygenRetryReady(tx.Context(), tx, node.record)
		}); e != nil {
			t.Fatal("publishing proven retirement", e)
		}
	}
	// The Owner can return later and choose the grant window without changing
	// the permanently signed nomination or asking the nodes to rerun Keygen.
	intent.ValidUntil -= 10_000
	q.Payload, _ = intent.Encode()
	digest, _ := intent.Hash()
	if !policyStarted {
		another := d
		another.Scope.SessionID = strings.Repeat("9", 64)
		if err := f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, another, identity.MessageTime(time.Now().UnixMilli()))
			return e
		}); !errors.Is(err, core.ErrInvalidTransition) {
			t.Fatal("locally unstarted node issued a conflicting opening stop", err)
		}
	}
	req := signedKeygenQuery(t, f.a, q, identity.ActionOwnerKeygenReauthorize)
	proofs.policy.Signature[0] ^= 1
	if _, e := aEngine.OwnerControl(ctx, al, req); !errors.Is(e, core.ErrAuthenticationFailed) {
		t.Fatal("accepted forged Policy retirement", e)
	}
	proofs.policy.Signature[0] ^= 1
	inspect := q
	inspect.Action = model.KeygenInspect
	inspect.Payload = []byte(intent.CreationID)
	inspect.OperationID = "check-before-grant"
	out, e := aEngine.OwnerControl(ctx, al, signedKeygenQuery(t, f.a, inspect, identity.ActionOwnerKeygenRead))
	var view ownerKeygenView
	if e != nil || json.Unmarshal(out.Payload, &view) != nil || view.NextAction != "OWNER_REAUTH_REQUIRED" {
		t.Fatal("missing verified Owner action", e, view)
	}
	unselected := intent
	unselected.NextID = strings.Repeat("f", 64)
	wrongNomination := q
	wrongNomination.OperationID = "not-the-proposed-successor"
	wrongNomination.Payload, e = unselected.Encode()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = aEngine.OwnerControl(ctx, al, signedKeygenQuery(t, f.a, wrongNomination, identity.ActionOwnerKeygenReauthorize)); !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("accepted a different S2", e)
	}
	req = signedKeygenQuery(t, f.a, q, identity.ActionOwnerKeygenReauthorize)
	proofs.candidateOnB = true
	if _, e := aEngine.OwnerControl(ctx, al, req); !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("stale ready event authorized a new candidate", e)
	}
	proofs.candidateOnB = false
	granted, e := aEngine.OwnerControl(ctx, al, req)
	if e != nil || granted.State != "KEYGEN_REAUTH_RECORDED" || granted.Hash != hex.EncodeToString(digest[:]) || len(granted.Receipt) == 0 {
		t.Fatal("new Owner grant", e, granted.State)
	}
	replay, e := aEngine.OwnerControl(ctx, al, req)
	if e != nil || string(replay.Receipt) != string(granted.Receipt) {
		t.Fatal("lost grant receipt changed on retry", e)
	}
	q.Instance = d.Policy.Device.Instance
	q.OperationID = "grant-b"
	remote, e := bEngine.OwnerControl(ctx, bl, signedKeygenQuery(t, f.b, q, identity.ActionOwnerKeygenReauthorize))
	if e != nil || remote.Hash != granted.Hash {
		t.Fatal("two nodes recorded different authorizations", e)
	}
	other, _ := retryCommand(t, f.a, f.pair, a, strings.Repeat("c", 64), "competing-grant")
	if _, e = aEngine.OwnerControl(ctx, al, signedKeygenQuery(t, f.a, other, identity.ActionOwnerKeygenReauthorize)); !errors.Is(e, core.ErrIdempotencyConflict) {
		t.Fatal("second grant for S1", e)
	}
	next := d
	next.Scope.SessionID = intent.NextID
	next.Scope.Operation.OwnerCommandHash = digest
	next.CreatedAt = intent.ValidFrom
	next.ExpiresAt = intent.ValidUntil
	for _, h := range []*pairingHTTP{f.a, f.b} {
		wrong := next
		wrong.Scope.Operation.OwnerCommandHash = d.Scope.Operation.OwnerCommandHash
		e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, err := tx.MPCSessions().Create(tx.Context(), wrong, wrong.ExpiresAt)
			return err
		})
		if !errors.Is(e, core.ErrAuthorizationDenied) {
			t.Fatal("unbound successor", e)
		}
		if e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			st := tx.MPCSessions()
			scope := storage.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}
			last, e := st.LatestKeygen(tx.Context(), scope, intent.CreationID)
			if e != nil || last.State != m.Created || last.StartAllocated || last.SessionID != intent.NextID {
				t.Fatal("approval skipped staging", last, e)
			}
			page, e := st.KeygenEvents(tx.Context(), scope, 0)
			if e != nil || len(page) < 2 || page[len(page)-2].Kind != "REAUTH_RECORDED" || page[len(page)-2].SuccessorID != intent.NextID {
				t.Fatal("authorization event", page, e)
			}
			old, e := st.Get(tx.Context(), intent.PreviousID)
			if e != nil || h == f.a && old.Record != a || h == f.b && old.Record != b {
				t.Fatal("old execution history changed", e)
			}
			staged, e := st.Get(tx.Context(), intent.NextID)
			if e != nil || staged.Record.Descriptor != next || staged.Record.State != m.Created {
				t.Fatal("mismatched successor", e)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	// Even this freshly approved S2 can lose its opening before it runs.
	// Move it only through the usual two signed stops; S3 inherits that grant.
	s3 := next
	s3.Scope.SessionID = strings.Repeat("e", 64)
	s3.CreatedAt = identity.MessageTime(time.Now().UnixMilli())
	codec, _ := canonicalcbor.NewMPCEnvelopeCodec()
	hash, _ := codec.HashDescriptor(s3)
	stop := m.Control{Kind: m.StopOpening, Hash: hash, Generation: 1, Issued: s3.CreatedAt, Expiry: s3.ExpiresAt}
	var receipts [2]identity.SignedPeerEnvelope
	nodes := []*pairingHTTP{f.a, f.b}
	for i, h := range nodes {
		var retired m.Record
		if e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			retired, e = tx.MPCSessions().Fence(tx.Context(), next.Scope.SessionID, s3, s3.CreatedAt)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		dev, e := h.f.keys.Devices().Open(ctx, []secret.InstanceUnlockLease{al, bl}[i])
		if e != nil {
			t.Fatal(e)
		}
		msg, e := stop.Message(retired, h.f.cfg.NodeRole)
		if e == nil {
			receipts[i], e = dev.SignPeerEnvelope(ctx, msg)
		}
		dev.Destroy()
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, h := range nodes {
		if e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Transfer(tx.Context(), next.Scope.SessionID, s3, receipts[0], receipts[1])
			return e
		}); e != nil {
			t.Fatal("authorized handoff", e)
		}
		testRunning(t, h, s3.Scope.SessionID)
	}
}

var _ pairapp.KeygenRecovery = (*creationEvidenceFixture)(nil)
