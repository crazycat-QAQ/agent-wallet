//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestOwnerKeygenEventsAreAtomicScopedAndDurable(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	d := mpcFixture()
	auth := setupAdmission(t, s, d, true)
	run, e := auth.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 110)
	if e != nil {
		t.Fatal(e)
	}
	undo := errors.New("rollback attempt")
	if e = s.WithinTransaction(ctx, func(tx store.TxPorts) error {
		if e := tx.MPCSessions().CompareAndSet(tx.Context(), auth, run); e != nil {
			return e
		}
		return undo
	}); e != undo {
		t.Fatal(e)
	}
	var cursor uint64
	if e = contend(s, func(tx store.TxPorts) error {
		rows, e := tx.MPCSessions().KeygenEvents(tx.Context(), store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, 0)
		if e != nil {
			return e
		}
		if len(rows) != 3 || rows[2].State != m.Authenticated || rows[2].StartAllocated {
			t.Fatal("uncommitted event visible", rows)
		}
		cursor = rows[2].Cursor
		return tx.MPCSessions().CompareAndSet(tx.Context(), auth, run)
	}); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	s = openStore(t, opts)
	if e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().Interrupt(tx.Context(), 120) }); e != nil {
		t.Fatal(e)
	}
	if e = contend(s, func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		rows, e := p.KeygenEvents(tx.Context(), store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, cursor)
		if e != nil {
			return e
		}
		if len(rows) != 2 || rows[0].State != m.Running || !rows[0].StartAllocated || rows[1].State != m.Unknown || rows[1].Failure != m.ProcessRestarted || !rows[1].StartAllocated {
			t.Fatal("restart or cursor lost durable state", rows)
		}
		latest, e := p.LatestKeygen(tx.Context(), store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, d.Scope.Operation.WalletCreationID)
		if e != nil || latest != rows[1] {
			t.Fatal("task lookup", latest, e)
		}
		for _, scope := range []struct {
			w core.WalletID
			b identity.MessageDigest
		}{{"other", d.Scope.WalletBindingHash}, {d.Scope.WalletID, identity.MessageDigest{9}}} {
			items, e := p.KeygenEvents(tx.Context(), store.KeygenReportScope{WalletID: scope.w, BindingHash: scope.b}, 0)
			if e != nil || len(items) != 0 {
				t.Fatal("scope leak", items, e)
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("UPDATE mpc_keygen_events SET start_allocated=0 WHERE state='UNKNOWN'"); e != nil {
		t.Fatal(e)
	}
	if e = contend(s, func(tx store.TxPorts) error {
		_, e := tx.MPCSessions().LatestKeygen(tx.Context(), store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, d.Scope.Operation.WalletCreationID)
		return e
	}); !errors.Is(e, core.ErrStorageFailure) {
		t.Fatal("corrupt start evidence", e)
	}
}

func TestOwnerKeygenCursorAcrossMultipleAttempts(t *testing.T) {
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	for i := 0; i < 3; i++ {
		d.Scope.SessionID = fmt.Sprintf("%064x", i+1)
		d.Scope.Operation.WalletCreationID = fmt.Sprintf("task-%d", i)
		auth := setupAdmission(t, s, d, i == 0)
		end, e := auth.Advance(m.Aborted, m.CancelledBeforeRun, identity.MessageDigest{1}, 130)
		if e != nil {
			t.Fatal(e)
		}
		if e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), auth, end) }); e != nil {
			t.Fatal(e)
		}
	}
	scope := store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}
	if e := contend(s, func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		first, e := p.KeygenEvents(tx.Context(), scope, 0)
		if e != nil {
			return e
		}
		second, e := p.KeygenEvents(tx.Context(), scope, first[len(first)-1].Cursor)
		if e != nil {
			return e
		}
		if len(first) != store.KeygenEventPage || len(first)+len(second) != 12 {
			t.Fatal("page boundary", len(first), len(second))
		}
		var last uint64
		for _, item := range append(first, second...) {
			if item.Cursor <= last {
				t.Fatal("cursor repeated")
			}
			last = item.Cursor
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestInvalidRetirementCannotFreeWalletForDifferentTask(t *testing.T) {
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	auth := setupAdmission(t, s, d, true)
	run, e := auth.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 110)
	if e != nil {
		t.Fatal(e)
	}
	end, e := run.Advance(m.Unknown, m.ProtocolUnknown, identity.MessageDigest{}, 120)
	if e != nil {
		t.Fatal(e)
	}
	if e = contend(s, func(tx store.TxPorts) error {
		if e := tx.MPCSessions().CompareAndSet(tx.Context(), auth, run); e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(tx.Context(), run, end)
	}); e != nil {
		t.Fatal(e)
	}
	// Simulate corrupted public retirement storage without using the trusted
	// entry point. The former unique slot must still be fail closed on admission.
	next := fmt.Sprintf("%064x", 13)
	_, e = s.db.Exec(`INSERT INTO mpc_keygen_retry_grants(previous_id,next_id,current_id,intent_hash,pairing_id,owner_proof,local_receipt,policy_receipt,valid_from,valid_until) VALUES(?,?,?,?,?,zeroblob(64),zeroblob(64),zeroblob(64),?,?)`, d.Scope.SessionID, next, next, fmt.Sprintf("%064x", 14), fmt.Sprintf("%064x", 15), 121, 600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("UPDATE mpc_sessions SET retirement_id=session_id WHERE session_id=?", d.Scope.SessionID); e != nil {
		t.Fatal(e)
	}
	other := d
	other.Scope.SessionID = fmt.Sprintf("%064x", 16)
	other.Scope.Operation.WalletCreationID = "unrelated-task"
	if e = contend(s, func(tx store.TxPorts) error {
		_, e := tx.MPCSessions().Create(tx.Context(), other, other.ExpiresAt)
		return e
	}); !errors.Is(e, core.ErrStorageFailure) {
		t.Fatal("corrupt retirement released the slot", e)
	}
}

func TestOwnerKeygenReopenPreservesArchivedOpeningBeforeSuccessor(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	old := mpcFixture()
	old.Scope.SessionID = strings.Repeat("f", 64)
	parts := []*m.Participant{&old.Local, &old.Policy}
	var keys [2]ed25519.PrivateKey
	for i, part := range parts {
		keys[i] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(70 + i)}, 32))
		part.Device.Key.PublicKey = identity.IdentityPublicKey(keys[i].Public().(ed25519.PublicKey))
		part.Device.Key.KeyID = identity.IdentityKeyID(part.Device.Key.PublicKey)
	}
	next := old
	next.Scope.SessionID = strings.Repeat("1", 64)
	next.CreatedAt++
	auth := setupAdmission(t, s, old, true)
	var r m.Record
	checkError(t, contend(s, func(tx store.TxPorts) error {
		var err error
		r, err = tx.MPCSessions().Fence(tx.Context(), old.Scope.SessionID, next, 110)
		return err
	}), nil)
	if r.State != m.Unknown || r.Descriptor != old || r.Version != auth.Version+1 || r.Failure != m.DeliveryUnknown {
		t.Fatal("unexpected opening disposition")
	}
	c, e := canonicalcbor.NewMPCEnvelopeCodec()
	checkError(t, e, nil)
	wire, e := canonicalcbor.New()
	checkError(t, e, nil)
	hashNext, e := c.HashDescriptor(next)
	checkError(t, e, nil)
	stop := m.Control{Kind: m.StopOpening, Generation: 1, Hash: hashNext, Issued: next.CreatedAt, Expiry: next.ExpiresAt}
	var proof [2]identity.SignedPeerEnvelope
	for i, part := range parts {
		msg, e := stop.Message(r, part.Device.Role)
		if e != nil {
			t.Fatal(e)
		}
		digest, e := wire.HashPeerEnvelope(msg)
		if e != nil {
			t.Fatal(e)
		}
		proof[i] = identity.SignedPeerEnvelope{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(keys[i], digest[:]))}
	}
	checkError(t, contend(s, func(tx store.TxPorts) error {
		_, err := tx.MPCSessions().Transfer(tx.Context(), old.Scope.SessionID, next, proof[0], proof[1])
		return err
	}), nil)
	current := reopenBaselineStore(t, s, opts)
	if e = contend(current, func(tx store.TxPorts) error {
		scope := store.KeygenReportScope{WalletID: old.Scope.WalletID, BindingHash: old.Scope.WalletBindingHash}
		events, e := tx.MPCSessions().KeygenEvents(tx.Context(), scope, 0)
		if e != nil {
			return e
		}
		states := []m.State{m.Created, m.Opening, m.Authenticated, m.Unknown, m.Created}
		if len(events) != len(states) {
			t.Fatal("lost keygen events", events)
		}
		for i, event := range events {
			id := old.Scope.SessionID
			version := core.StateVersion(i + 1)
			if i == len(states)-1 {
				id, version = next.Scope.SessionID, 1
			}
			if event.SessionID != id || event.Version != version || event.State != states[i] || event.StartAllocated {
				t.Fatal("incorrect archived opening timeline", event)
			}
		}
		archived, e := tx.MPCSessions().Get(tx.Context(), old.Scope.SessionID)
		if e != nil || archived.Record != r {
			t.Fatal("archived record changed", e)
		}
		latest, e := tx.MPCSessions().LatestKeygen(tx.Context(), scope, old.Scope.Operation.WalletCreationID)
		if e != nil || latest != events[len(events)-1] {
			t.Fatal("archive shadowed successor", latest, e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
