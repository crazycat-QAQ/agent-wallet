package sqlite

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"strings"
	"testing"
)

func mpcFixture() m.Descriptor {
	p := func(id string, role core.NodeRole, k byte) m.Participant {
		key := identity.IdentityPublicKey{k}
		return m.Participant{Device: pairing.Device{Instance: core.InstanceID(id), DeviceID: "device-" + id, Role: role, Key: identity.CredentialKey{PublicKey: key, KeyID: identity.IdentityKeyID(key)}, CredentialVersion: 1}, PartyID: id}
	}
	return m.Descriptor{Scope: m.Scope{ProtocolVersion: 1, ProtocolID: pairing.ProtocolCMP, Environment: "test", WalletID: "wallet-1", KeyRef: "root", SessionID: strings.Repeat("a", 64), WalletBindingHash: identity.MessageDigest{1}, WalletBindingVersion: 1, ParticipantSet: [2]string{"instance-1", "policy"}, Operation: m.OperationContext{Kind: m.Keygen, WalletCreationID: "create", OwnerCommandHash: identity.MessageDigest{1}}}, Local: p("instance-1", core.RoleLocal, 1), Policy: p("policy", core.RolePolicy, 2), Coordinator: "instance-1", CreatedAt: 100, ExpiresAt: 1000}
}
func TestMPCPersistedSingleFlightCASAndReplay(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedInstance(t, s)
	seed := walletFixture()
	seed["mode"] = "mpc_2of2"
	if err := insertFixture(s.db, "wallet_metadata", seed); err != nil {
		t.Fatal(err)
	}
	d := mpcFixture()
	other := d
	other.Scope.SessionID = strings.Repeat("b", 64)
	txn := func(fn func(store.MPCSessionStore) error) error {
		return s.WithinTransaction(ctx, func(tx store.TxPorts) error { return fn(tx.MPCSessions()) })
	}
	var cur m.Record
	if err := txn(func(p store.MPCSessionStore) error { v, e := p.Create(ctx, d, 600); cur = v.Record; return e }); err != nil {
		t.Fatal(err)
	}
	if err := txn(func(p store.MPCSessionStore) error { _, e := p.Create(ctx, other, 600); return e }); !errors.Is(err, core.ErrAlreadyExists) {
		t.Fatal("parallel key admitted", err)
	}
	for _, state := range []m.State{m.Opening, m.Authenticated, m.Running} {
		next, e := cur.Advance(state, m.NoFailure, identity.MessageDigest{}, cur.UpdatedAt+1)
		if e != nil {
			t.Fatal(e)
		}
		if e = txn(func(p store.MPCSessionStore) error { return p.CompareAndSet(ctx, cur, next) }); e != nil {
			t.Fatal(e)
		}
		if e = txn(func(p store.MPCSessionStore) error { return p.CompareAndSet(ctx, cur, next) }); !errors.Is(e, core.ErrVersionConflict) {
			t.Fatal("stale CAS", e)
		}
		cur = next
	}
	h := m.Header{Scope: d.Scope, Sender: d.Local.Sender(), Round: 1, MessageType: "round", MessageID: "one", PayloadHash: identity.MessageDigest{2}, IssuedAt: 110, ExpiresAt: 500}
	payload := []byte("opaque-MPC-canary-test-fixture")
	scanner := canary.New(t)
	scanner.Add(t, "round", payload)
	codec, _ := canonicalcbor.NewMPCEnvelopeCodec()
	h.PayloadHash, _ = codec.HashMPCPayload(payload)
	h.PayloadBytes = uint64(len(payload))
	env, e := m.NewEnvelope(h, payload, identity.MessageSignature{1})
	if e != nil {
		t.Fatal(e)
	}
	wire, e := codec.EncodeMPCEnvelope(env)
	env.Destroy()
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := codec.DecodeMPCEnvelope(wire)
	clear(wire)
	if e != nil {
		t.Fatal(e)
	}
	h = decoded.Header
	decoded.Destroy()
	clear(payload)
	consume := func(want bool) error {
		return txn(func(p store.MPCSessionStore) error {
			fresh, e := p.Consume(ctx, h, 120)
			if e == nil && fresh != want {
				t.Fatal("dedup", fresh)
			}
			return e
		})
	}
	if e := consume(true); e != nil {
		t.Fatal(e)
	}
	seen := scanner.Tree(t, opts.Directory.Path)
	if !seen[localfs.DatabaseFileName] || !seen[localfs.DatabaseFileName+"-wal"] {
		t.Fatal("missing SQLite or WAL canary surface")
	}
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	s = openStore(t, opts)
	if err := txn(func(p store.MPCSessionStore) error {
		saved, err := p.Get(ctx, d.Scope.SessionID)
		if err == nil && saved.RunningSinceMS != int64(cur.UpdatedAt) {
			t.Fatalf("reopened session start = %d, want %d", saved.RunningSinceMS, cur.UpdatedAt)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e := consume(false); e != nil {
		t.Fatal(e)
	}
	h.Round++
	if e := consume(false); !errors.Is(e, core.ErrIdempotencyConflict) {
		t.Fatal("equivocation", e)
	}
	next, e := cur.Advance(m.Unknown, m.LeaseExpired, identity.MessageDigest{}, 601)
	if e != nil {
		t.Fatal(e)
	}
	if e = txn(func(p store.MPCSessionStore) error { return p.CompareAndSet(ctx, cur, next) }); e != nil {
		t.Fatal(e)
	}
	if e = txn(func(p store.MPCSessionStore) error { _, e := p.Create(ctx, other, 900); return e }); !errors.Is(e, core.ErrAlreadyExists) {
		t.Fatal("unknown released slot", e)
	}
}

func TestMPCRacingSessionClaimsAndRollback(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, storeOptions(t))
	seedInstance(t, s)
	row := walletFixture()
	row["mode"] = "mpc_2of2"
	if err := insertFixture(s.db, "wallet_metadata", row); err != nil {
		t.Fatal(err)
	}
	d := mpcFixture()
	claim := func(id string, rollback bool) error {
		candidate := d
		candidate.Scope.SessionID = id
		return s.WithinTransaction(ctx, func(tx store.TxPorts) error {
			if _, e := tx.MPCSessions().Create(ctx, candidate, 600); e != nil {
				return e
			}
			if rollback {
				return core.ErrScopeMismatch
			}
			return nil
		})
	}
	if e := claim(d.Scope.SessionID, true); e != core.ErrScopeMismatch {
		t.Fatal(e)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, id := range []string{d.Scope.SessionID, strings.Repeat("b", 64)} {
		go func() { <-start; errs <- claim(id, false) }()
	}
	close(start)
	success := 0
	for range 2 {
		e := <-errs
		if e == nil {
			success++
		} else if e != core.ErrAlreadyExists && e != core.ErrTransactionInUse {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal("both or neither claimed key")
	}
	var count int
	if e := s.db.QueryRow("SELECT count(*) FROM mpc_sessions").Scan(&count); e != nil || count != 1 {
		t.Fatal("persisted claims", count, e)
	}
}

func TestMPCRestartCannotDeclareRunningSessionUnstarted(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedInstance(t, s)
	row := walletFixture()
	row["mode"] = "mpc_2of2"
	if e := insertFixture(s.db, "wallet_metadata", row); e != nil {
		t.Fatal(e)
	}
	d := mpcFixture()
	var rec m.Record
	if e := s.WithinTransaction(ctx, func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		v, e := p.Create(ctx, d, 600)
		if e != nil {
			return e
		}
		rec = v.Record
		for _, state := range []m.State{m.Opening, m.Authenticated, m.Running} {
			n, e := rec.Advance(state, m.NoFailure, identity.MessageDigest{}, rec.UpdatedAt+1)
			if e != nil {
				return e
			}
			if e = p.CompareAndSet(ctx, rec, n); e != nil {
				return e
			}
			rec = n
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	s = openStore(t, opts)
	if e := s.WithinTransaction(ctx, func(tx store.TxPorts) error { return tx.MPCSessions().Interrupt(tx.Context(), 120) }); e != nil {
		t.Fatal(e)
	}
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	if e := s.WithinTransaction(ctx, func(tx store.TxPorts) error {
		cur, e := tx.MPCSessions().Get(tx.Context(), d.Scope.SessionID)
		if e != nil {
			return e
		}
		if cur.Record.State != m.Unknown || cur.Record.Failure != m.ProcessRestarted {
			t.Fatal("lost restart classification")
		}
		_, e = tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, next, 130)
		return e
	}); !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("started session issued nonstart receipt", e)
	}
}
