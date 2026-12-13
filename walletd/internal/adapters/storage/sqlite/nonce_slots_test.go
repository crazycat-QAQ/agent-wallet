//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

// 5A allocation scenarios now use the real 6A authenticated atomic abort.
func seedReleasedSlot(t *testing.T, f *prepareFixture, r evm.PreparedRecord) evm.NonceReleaseCheckpoint {
	t.Helper()
	service := abortService(t, f, nil)
	q := abortRequest(t, f, r, evm.AbortCancel, "release-"+r.Job.Ref.RequestID)
	receipt, e := service.Abort(context.Background(), q)
	checkError(t, e, nil)
	return receipt
}
func TestNonceSlotsReuse7Keep8AndCountActualOccupancy(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	a, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "a7"))
	checkError(t, e, nil)
	b, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.ERC20Transfer, 0), "b8"))
	checkError(t, e, nil)
	release := seedReleasedSlot(t, f, a)
	var account evm.NonceAccount
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		lease, e := tx.Nonces().Get(tx.Context(), release.Lease)
		if e != nil {
			return e
		}
		account = lease.Account
		c, e := tx.Nonces().Cursor(tx.Context(), account)
		if e != nil {
			return e
		}
		if c.Next != 9 || c.Version != 3 || c.Outstanding != 1 {
			t.Fatal("history counted as capacity", c)
		}
		sel, e := tx.Nonces().Select(tx.Context(), account, 7, 7)
		if e != nil {
			return e
		}
		n, _ := sel.Nonce.Uint64()
		if n != 7 || sel.Generation != 2 || !sel.Reuse {
			t.Fatal("hole not selected")
		}
		return nil
	}), nil)
	// Source activity is still at 7. Both source and persisted Plan bindings use
	// the new generation. The old initial response and lease remain immutable.
	f.deps.MaxOutstanding = 2
	capped, e := app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	c, e := capped.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "c7"))
	checkError(t, e, nil)
	n, _ := c.Plan.Parameters().Nonce.Uint64()
	if n != 7 || c.NonceGeneration != 2 {
		t.Fatal("did not reuse smallest safe hole")
	}
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		old, e := tx.Transactions().GetPrepared(tx.Context(), a.Job.Ref)
		if e != nil {
			return e
		}
		if old.Job != a.Job || old.NonceGeneration != 1 || !old.Plan.Equal(a.Plan) {
			t.Fatal("old snapshot rewritten")
		}
		oldLease, e := tx.Nonces().Get(tx.Context(), release.Lease)
		if e != nil {
			return e
		}
		if oldLease.Generation != 1 {
			t.Fatal("history lease generation changed")
		}
		slot, e := tx.Nonces().Slot(tx.Context(), account, c.Plan.Parameters().Nonce)
		if e != nil {
			return e
		}
		if slot.Lease.RequestID != c.Job.Ref.RequestID || slot.Generation != 2 {
			t.Fatal("new owner not fenced")
		}
		cur, e := tx.Nonces().Cursor(tx.Context(), account)
		if e != nil {
			return e
		}
		if cur.Next != 9 || cur.Version != 4 || cur.Outstanding != 2 {
			t.Fatal("high water/count wrong", cur)
		}
		unchanged, e := tx.Transactions().GetPrepared(tx.Context(), b.Job.Ref)
		if e != nil {
			return e
		}
		if !unchanged.Plan.Equal(b.Plan) {
			t.Fatal("nonce8 moved")
		}
		return nil
	}), nil)
	d, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "d9"))
	checkError(t, e, nil)
	number, _ := d.Plan.Parameters().Nonce.Uint64()
	if number != 9 {
		t.Fatal("append duplicated nonce8")
	}
}
func TestNonceSlotsRejectUnprovenHolesAndPendingConflicts(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	a, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "unproven"))
	checkError(t, e, nil)
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		l, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: a.Job.Ref.Wallet, RequestID: a.Job.Ref.RequestID})
		if e != nil {
			return e
		}

		_, e = tx.Nonces().Select(tx.Context(), l.Account, 7, 7)
		return e
	}), nil)
	// A bare FREE flag without a bound successful abort is never enough.
	_, e = f.s.db.Exec("UPDATE nonce_slots SET state='REUSABLE',version=version+1")
	checkError(t, e, nil)
	_, e = f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "reject-fake"))
	checkError(t, e, core.ErrStorageFailure)
	f.sequence-- // the failed transaction consumed no session sequence
	_, e = f.s.db.Exec("UPDATE nonce_slots SET state='RESERVED',version=version-1")
	checkError(t, e, nil)
	seedReleasedSlot(t, f, a)
	f.rpc.set(7, 8)
	_, e = f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "pending-conflict"))
	checkError(t, e, core.ErrVersionConflict)
	f.sequence-- // the conflicting observation also rolls replay back
	f.rpc.set(0, 0)
	c, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "after-rpc-regression"))
	checkError(t, e, nil)
	n, _ := c.Plan.Parameters().Nonce.Uint64()
	if n != 7 || c.NonceGeneration != 2 {
		t.Fatal("pending regression made another unknown hole")
	}
}
func TestNonceSlotsReopenPreservesPreparedProofAndHistory(t *testing.T) {
	f := newPrepareFixture(t)
	request := f.request(t, f.intent(t, evm.NativeTransfer, 0), "prepared-before-reopen")
	r, e := f.service.Prepare(context.Background(), request)
	checkError(t, e, nil)
	checkList := func(s *Store) {
		t.Helper()
		checkError(t, s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			rows, err := tx.Transactions().List(tx.Context(), job.Query{Wallet: r.Job.Ref.Wallet, Environment: r.Job.Ref.Environment, Agent: r.Job.Agent, Limit: 10})
			if err == nil && (len(rows) != 1 || rows[0] != r.Job) {
				t.Fatal("transaction list lost prepared job")
			}
			return err
		}), nil)
	}
	checkList(f.s)
	var before []byte
	checkError(t, f.s.db.QueryRow("SELECT result FROM authenticated_operation_records").Scan(&before), nil)
	current := reopenBaselineStore(t, f.s, f.opts)
	checkList(current)
	checkError(t, current.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		restored, e := tx.Transactions().GetPrepared(tx.Context(), r.Job.Ref)
		if e != nil {
			return e
		}
		if restored.Job != r.Job || restored.Proof != r.Proof || restored.NonceGeneration != 1 || !restored.Plan.Equal(r.Plan) {
			t.Fatal("reopen changed prepared snapshot")
		}
		l, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: f.source.Ref.Wallet, RequestID: r.Job.Ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := tx.Nonces().Slot(tx.Context(), l.Account, l.Nonce)
		if e != nil {
			return e
		}
		if slot.Generation != 1 || slot.State != evm.NonceReserved || slot.Lease != l.Ref {
			t.Fatal("reserved nonce changed on reopen")
		}
		return nil
	}), nil)
	var after []byte
	checkError(t, current.db.QueryRow("SELECT result FROM authenticated_operation_records").Scan(&after), nil)
	if !bytes.Equal(before, after) {
		t.Fatal("operation receipt rewritten")
	}
	// A new baseline uses only the generation-aware allocation tables.
	var leases, allocations, slots int
	checkError(t, current.db.QueryRow("SELECT count(*) FROM nonce_leases").Scan(&leases), nil)
	checkError(t, current.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&allocations), nil)
	checkError(t, current.db.QueryRow("SELECT count(*) FROM nonce_slots").Scan(&slots), nil)
	if leases != 0 || allocations != 1 || slots != 1 {
		t.Fatal("reopening changed nonce history")
	}
}

func TestNonceSlotsConcurrentHoleClaimsAreExclusive(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	a, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "hole-a"))
	checkError(t, e, nil)
	seedReleasedSlot(t, f, a)
	now := time.Now().UTC()
	coordinator := nonceCoordinator(t, f.s, f.rpc, &now)
	const size = 6
	preps := make([]*app.NoncePreparation, size)
	for i := range size {
		preps[i], e = coordinator.Prepare(context.Background(), nonceRequest(f.source, fmt.Sprintf("claim-%d", i)))
		checkError(t, e, nil)
	}
	results := make([]evm.NonceLease, size)
	errs := make([]error, size)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range size {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					var e error
					results[i], e = coordinator.Lease(tx, preps[i], 100)
					return e
				})
				if errors.Is(e, core.ErrTransactionInUse) {
					select {
					case <-ctx.Done():
						errs[i] = ctx.Err()
						return
					case <-time.After(time.Millisecond):
						continue
					}
				}
				errs[i] = e
				return
			}
		}(i)
	}
	wg.Wait()
	seen := map[uint64]bool{}
	for i, e := range errs {
		checkError(t, e, nil)
		n, _ := results[i].Nonce.Uint64()
		if seen[n] {
			t.Fatal("duplicate nonce claim")
		}
		seen[n] = true
		if n == 7 && results[i].Generation != 2 {
			t.Fatal("generation not advanced")
		}
	}
	if !seen[7] {
		t.Fatal("hole skipped")
	}
}

func TestNonceSlotsSmallestOfMultipleHolesAndRestart(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	records := make([]evm.PreparedRecord, 4)
	for i := range records {
		var e error
		records[i], e = f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), fmt.Sprintf("multiple-%d", i)))
		checkError(t, e, nil)
	}
	seedReleasedSlot(t, f, records[0])
	seedReleasedSlot(t, f, records[2])
	// Persist and restart before any new holder is selected. No free slot is
	// reconstructed from missing rows, and both source abort receipts survive.
	checkError(t, f.s.Close(context.Background()), nil)
	s := openStore(t, f.opts)
	account := evm.NonceAccount{InstanceID: f.source.Ref.Wallet.InstanceID, Environment: "test", Chain: f.source.Scope.Selection.Chain, Address: records[0].Plan.Parameters().From}
	checkError(t, s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		first, e := tx.Nonces().Select(tx.Context(), account, 7, 7)
		if e != nil {
			return e
		}
		n, _ := first.Nonce.Uint64()
		if n != 7 || first.Generation != 2 {
			t.Fatal("minimum hole not retained")
		}
		// Pending conflict at 7 must not silently skip to the other free slot 9.
		_, e = tx.Nonces().Select(tx.Context(), account, 7, 8)
		checkError(t, e, core.ErrVersionConflict)
		cur, e := tx.Nonces().Cursor(tx.Context(), account)
		if e != nil {
			return e
		}
		if cur.Next != 11 || cur.Outstanding != 2 {
			t.Fatal("restart changed occupancy")
		}
		return nil
	}), nil)
}
func TestNonceSlotsReuseWritesRollBackTogether(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	a, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "before-reuse-fault"))
	checkError(t, e, nil)
	seedReleasedSlot(t, f, a)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "reuse-fault")
	_, e = f.s.db.Exec("CREATE TRIGGER fail_reused_job BEFORE INSERT ON transaction_jobs_v2 BEGIN SELECT RAISE(ABORT,'test reused Job fault'); END")
	checkError(t, e, nil)
	out, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, core.ErrStorageFailure)
	if out.Job != (job.Job{}) {
		t.Fatal("partial reused plan published")
	}
	account := evm.NonceAccount{InstanceID: f.source.Ref.Wallet.InstanceID, Environment: "test", Chain: f.source.Scope.Selection.Chain, Address: a.Plan.Parameters().From}
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		slot, e := tx.Nonces().Slot(tx.Context(), account, a.Plan.Parameters().Nonce)
		if e != nil {
			return e
		}
		if slot.State != evm.NonceReusable || slot.Generation != 1 || slot.Lease.RequestID != a.Job.Ref.RequestID {
			t.Fatal("rollback consumed free slot")
		}
		c, e := tx.Nonces().Cursor(tx.Context(), account)
		if e != nil {
			return e
		}
		if c.Next != 8 || c.Outstanding != 0 {
			t.Fatal("rollback changed cursor")
		}
		return nil
	}), nil)
	_, e = f.s.db.Exec("DROP TRIGGER fail_reused_job")
	checkError(t, e, nil)
	out, e = f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if out.NonceGeneration != 2 || out.Plan.Parameters().Nonce != a.Plan.Parameters().Nonce {
		t.Fatal("retry allocated a different slot")
	}
}
func TestNonceSlotsNoLegacyFallbackOrUnprovenCapacityRelease(t *testing.T) {
	f := newPrepareFixture(t)
	r, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, evm.NativeTransfer, 0), "corruption"))
	checkError(t, e, nil)
	account := evm.NonceAccount{InstanceID: f.source.Ref.Wallet.InstanceID, Environment: "test", Chain: f.source.Scope.Selection.Chain, Address: r.Plan.Parameters().From}
	for _, statement := range []string{"DELETE FROM nonce_slots", "DELETE FROM nonce_allocations", "UPDATE nonce_slots SET generation=2,version=2", "UPDATE nonce_slots SET state='REUSABLE',version=version+1"} {
		raw, e := f.s.db.Begin()
		checkError(t, e, nil)
		_, e = raw.Exec(statement)
		checkError(t, e, nil)
		if statement == "UPDATE nonce_slots SET generation=2,version=2" {
			_, e = readNonceSlot(context.Background(), raw, account, r.Plan.Parameters().Nonce)
		} else {
			_, e = readNonceCursor(context.Background(), raw, account)
		}
		if e == nil {
			t.Fatal("inconsistent slot/assignment accepted", statement)
		}
		checkError(t, raw.Rollback(), nil)
	}
	// A missing authority table must fail closed even when nonce_leases exists.
	raw, e := f.s.db.Begin()
	checkError(t, e, nil)
	_, e = raw.Exec("ALTER TABLE nonce_slots RENAME TO hidden_nonce_slots")
	checkError(t, e, nil)
	_, e = readNonceCursor(context.Background(), raw, account)
	checkError(t, e, core.ErrStorageFailure)
	checkError(t, raw.Rollback(), nil)
}
