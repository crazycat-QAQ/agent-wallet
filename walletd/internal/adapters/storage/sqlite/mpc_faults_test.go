package sqlite

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func setupAdmission(t *testing.T, s *Store, d m.Descriptor, seed bool) m.Record {
	t.Helper()
	if seed {
		seedInstance(t, s)
		row := walletFixture()
		row["mode"] = "mpc_2of2"
		if e := insertFixture(s.db, "wallet_metadata", row); e != nil {
			t.Fatal(e)
		}
	}
	var r m.Record
	e := s.WithinTransaction(context.Background(), func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		v, e := p.Create(tx.Context(), d, d.ExpiresAt)
		if e != nil {
			return e
		}
		r = v.Record
		for _, state := range []m.State{m.Opening, m.Authenticated} {
			next, e := r.Advance(state, m.NoFailure, identity.MessageDigest{}, r.UpdatedAt+1)
			if e != nil {
				return e
			}
			if e = p.CompareAndSet(tx.Context(), r, next); e != nil {
				return e
			}
			r = next
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func contend(s *Store, fn func(store.TxPorts) error) error {
	for i := 0; i < 200; i++ {
		e := s.WithinTransaction(context.Background(), fn)
		if !errors.Is(e, core.ErrTransactionInUse) {
			return e
		}
		time.Sleep(time.Millisecond)
	}
	return core.ErrTransactionInUse
}
func TestMPCStartAndFenceAreExclusive(t *testing.T) {
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	auth := setupAdmission(t, s, d, true)
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	started, e := auth.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 105)
	if e != nil {
		t.Fatal(e)
	}
	start := make(chan struct{})
	result := make(chan error, 2)
	go func() {
		<-start
		result <- contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), auth, started) })
	}()
	go func() {
		<-start
		result <- contend(s, func(tx store.TxPorts) error {
			_, e := tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, next, 110)
			return e
		})
	}()
	close(start)
	win := 0
	for range 2 {
		e := <-result
		if e == nil {
			win++
		} else if e != core.ErrVersionConflict && e != core.ErrInvalidTransition {
			t.Fatal(e)
		}
	}
	if win != 1 {
		t.Fatal("both or neither admitted")
	}
}
func TestMPCFenceNominatesAtMostOneSuccessor(t *testing.T) {
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	setupAdmission(t, s, d, true)
	start := make(chan struct{})
	result := make(chan error, 2)
	for _, b := range []string{"b", "c"} {
		go func() {
			<-start
			q := d
			q.Scope.SessionID = strings.Repeat(b, 64)
			result <- contend(s, func(tx store.TxPorts) error {
				_, e := tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, q, 140)
				return e
			})
		}()
	}
	close(start)
	success := 0
	for range 2 {
		e := <-result
		if e == nil {
			success++
		} else if e != core.ErrIdempotencyConflict {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal("conflicting nominations")
	}
}

func TestMPCCorruptDispositionCannotAuthorizeSuccessor(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	setupAdmission(t, s, d, true)
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	if e := contend(s, func(tx store.TxPorts) error {
		_, e := tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, next, 110)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "DELETE FROM mpc_sessions WHERE session_id=?", d.Scope.SessionID); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, "UPDATE mpc_opening_stops SET local_receipt=zeroblob(64),policy_receipt=zeroblob(64)"); e != nil {
		t.Fatal(e)
	}
	var staged store.LeasedSession
	if e = insertSession(ctx, tx, next, next.ExpiresAt, d.Scope.SessionID, &staged); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{d.Scope.SessionID, next.Scope.SessionID} {
		if _, e = readMPC(ctx, tx, id); e != core.ErrStorageFailure {
			t.Fatal("accepted corrupt no-start evidence", e)
		}
	}
}
func TestMPCAbortConsumesKeygenGrant(t *testing.T) {
	s := openStore(t, storeOptions(t))
	d := mpcFixture()
	run := func(r m.Record) (m.Record, error) {
		n, e := r.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 110)
		if e != nil {
			return m.Record{}, e
		}
		e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, n) })
		return n, e
	}
	a := setupAdmission(t, s, d, true)
	r, e := run(a)
	if e != nil {
		t.Fatal(e)
	}
	abort, e := r.Advance(m.Aborted, m.ProtocolAborted, identity.MessageDigest{7}, 120)
	if e != nil {
		t.Fatal(e)
	}
	if e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, abort) }); e != nil {
		t.Fatal(e)
	}
	d.Scope.SessionID = strings.Repeat("b", 64)
	for _, grant := range []identity.MessageDigest{d.Scope.Operation.OwnerCommandHash, {7}} {
		d.Scope.Operation.OwnerCommandHash = grant
		e = contend(s, func(tx store.TxPorts) error { _, e := tx.MPCSessions().Create(tx.Context(), d, d.ExpiresAt); return e })
		if e != core.ErrAlreadyExists {
			t.Fatal("reused or unapproved grant occupied another session", e)
		}
	}
}
func TestMPCProcessKillKeepsKeyFenced(t *testing.T) {
	const variable = "AW_CH10_KILL_STORE"
	if path := os.Getenv(variable); path != "" {
		s, e := Open(context.Background(), Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
		if e != nil {
			t.Fatal(e)
		}
		d := mpcFixture()
		r := setupAdmission(t, s, d, true)
		run, e := r.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 110)
		if e != nil {
			t.Fatal(e)
		}
		if e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, run) }); e != nil {
			t.Fatal(e)
		}
		ready := os.NewFile(3, "ready")
		if _, e = ready.Write([]byte{1}); e != nil {
			t.Fatal(e)
		}
		ready.Close()
		var buf [1]byte
		_, _ = os.Stdin.Read(buf[:])
		t.Fatal("unexpected parent release")
	}
	opts := storeOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rd, wr, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer rd.Close()
	defer wr.Close()
	input, hold, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer input.Close()
	defer hold.Close()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMPCProcessKillKeepsKeyFenced$")
	cmd.Env = append(os.Environ(), variable+"="+opts.Directory.Path)
	cmd.ExtraFiles = []*os.File{wr}
	cmd.Stdin = input
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	wr.Close()
	input.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill() }()
	var ready [1]byte
	if _, e = io.ReadFull(rd, ready[:]); e != nil || ready[0] != 1 {
		t.Fatal("child did not commit RUNNING", e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if <-done == nil {
		t.Fatal("child was not killed")
	}
	s := openStore(t, opts)
	d := mpcFixture()
	e = contend(s, func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		if e := p.Interrupt(tx.Context(), 150); e != nil {
			return e
		}
		v, e := p.Get(tx.Context(), d.Scope.SessionID)
		if e != nil {
			return e
		}
		if v.Record.State != m.Unknown || v.Record.Failure != m.ProcessRestarted {
			t.Fatal("lost restart fence")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	q := d
	q.Scope.SessionID = strings.Repeat("b", 64)
	e = contend(s, func(tx store.TxPorts) error { _, e := tx.MPCSessions().Create(tx.Context(), q, 600); return e })
	if e != core.ErrAlreadyExists {
		t.Fatal("post-kill second execution", e)
	}
}

func TestMPCReopenUnknownWithoutTimingIsNotProofOfNonstart(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	d := mpcFixture()
	auth := setupAdmission(t, s, d, true)
	run, e := auth.Advance(m.Running, m.NoFailure, identity.MessageDigest{}, 110)
	checkError(t, e, nil)
	unknown, e := run.Advance(m.Unknown, m.DeliveryUnknown, identity.MessageDigest{}, 120)
	checkError(t, e, nil)
	checkError(t, contend(s, func(tx store.TxPorts) error {
		p := tx.MPCSessions()
		if err := p.CompareAndSet(tx.Context(), auth, run); err != nil {
			return err
		}
		return p.CompareAndSet(tx.Context(), run, unknown)
	}), nil)

	// Losing the timing observation cannot erase the durable execution start
	// or make an UNKNOWN attempt eligible for a fresh opening.
	result, e := s.db.Exec("DELETE FROM mpc_running_times WHERE session_id=?", d.Scope.SessionID)
	checkError(t, e, nil)
	checkError(t, exactlyOne(result), nil)
	current := reopenBaselineStore(t, s, opts)
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	e = contend(current, func(tx store.TxPorts) error {
		r, e := tx.MPCSessions().Get(tx.Context(), d.Scope.SessionID)
		if e != nil {
			return e
		}
		if r.Record != unknown || r.RunningSinceMS != 0 {
			t.Fatal("reopen changed UNKNOWN session or invented a start time")
		}
		events, e := tx.MPCSessions().KeygenEvents(tx.Context(), store.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, 0)
		if e != nil {
			return e
		}
		states := []m.State{m.Created, m.Opening, m.Authenticated, m.Running, m.Unknown}
		if len(events) != len(states) {
			t.Fatal("reopen changed event count", events)
		}
		for i, event := range events {
			if event.SessionID != d.Scope.SessionID || event.Version != core.StateVersion(i+1) || event.State != states[i] || event.StartAllocated != (i >= 3) {
				t.Fatal("lost start evidence or changed session history", event)
			}
		}
		_, e = tx.MPCSessions().Fence(tx.Context(), d.Scope.SessionID, next, 130)
		return e
	})
	if e != core.ErrInvalidTransition {
		t.Fatal("UNKNOWN admitted to handoff", e)
	}
}

func TestMPCFenceRejectsAlreadyUsedSuccessorBeforeStopping(t *testing.T) {
	s := openStore(t, storeOptions(t))
	source := mpcFixture()
	used := source
	used.Scope.SessionID = strings.Repeat("e", 64)
	old := setupAdmission(t, s, used, true)
	end, e := old.Advance(m.Aborted, m.CancelledBeforeRun, identity.MessageDigest{9}, 120)
	if e != nil {
		t.Fatal(e)
	}
	if e = contend(s, func(tx store.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), old, end) }); e != nil {
		t.Fatal(e)
	}
	active := setupAdmission(t, s, source, false)
	e = contend(s, func(tx store.TxPorts) error {
		_, e := tx.MPCSessions().Fence(tx.Context(), source.Scope.SessionID, used, 150)
		return e
	})
	if e != core.ErrAlreadyExists {
		t.Fatalf("used successor nominated: %v", e)
	}
	if e = contend(s, func(tx store.TxPorts) error {
		r, e := tx.MPCSessions().Get(tx.Context(), source.Scope.SessionID)
		if e == nil && r.Record != active {
			t.Fatal("invalid nomination stopped live session")
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
}
