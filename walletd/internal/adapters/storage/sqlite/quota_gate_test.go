//go:build linux || darwin

package sqlite

import (
	"context"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"sync"
	"testing"
	"time"
)

func reservedQuota(t *testing.T, q *quotaFixture, id string) (evm.PreparedRecord, signing.ApprovedSigningState) {
	t.Helper()
	p := q.h.confirmed(t, evm.NativeTransfer, id)
	_, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
	checkError(t, e, nil)
	s, e := q.service.Resolve(context.Background(), signing.SigningReference{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
	checkError(t, e, nil)
	return p, s
}
func exposureRequest(s signing.ApprovedSigningState, attempt string) quota.LockExposureRequest {
	return quota.LockExposureRequest{Ref: job.JobRef{Environment: s.Instance.Environment, Wallet: s.Input.Root.Ref, RequestID: s.Input.RequestID}, ReservationID: s.Input.ReservationID, AuthorizationHash: quota.Hash(s.Input.AuthorizationReceiptHash), PlanHash: s.Input.PlanHash, SigningAttemptID: attempt, Mode: core.WalletLocalHD}
}
func TestQuotaGateTransfersReservationAndReturnsCommitExactlyOnce(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p, state := reservedQuota(t, q, "gate")
	gate, e := q.service.LocalHDGate(q.lease)
	checkError(t, e, nil)
	commit, e := gate.Commit(context.Background(), state, "attempt")
	checkError(t, e, nil)
	checkError(t, commit.ValidateFor(state, "attempt", time.Now().UTC()), nil)
	checkError(t, gate.Current(context.Background(), state, commit), nil)
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		if v.State != quota.Exposed || v.Version != 2 {
			t.Fatal("not exposed")
		}
		refs, e := tx.Quota().PendingLocal(tx.Context(), p.Job.Ref.Wallet.InstanceID, p.Job.Ref.Environment, "", 32)
		if e != nil || len(refs) != 1 || refs[0] != p.Job.Ref {
			t.Fatal("worker lost original exposed request", refs, e)
		}
		refs, e = tx.Quota().PendingLocal(tx.Context(), p.Job.Ref.Wallet.InstanceID, p.Job.Ref.Environment, p.Job.Ref.RequestID, 32)
		if e != nil || len(refs) != 0 {
			t.Fatal("non-advancing worker cursor", refs, e)
		}
		auth, e := tx.Quota().Authorization(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		snap, e := tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(p.Job.Ref))
		if e != nil {
			return e
		}
		c := quotaFork(auth.Receipt.Reservation, "other", 88)
		c.CreatedAt = time.Now().UTC()
		c.UpdatedAt = c.CreatedAt
		c.ValidUntil = c.CreatedAt.Add(time.Minute)
		balance, e := quota.Assess(q.h.fields.Rules, snap, c, time.Now().UTC(), false)
		if e != nil {
			return e
		}
		if balance.Native != quotaNumber("9800") {
			t.Fatal("reservation/exposure double-debited")
		}
		j, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		if e == nil && (j.State != job.SigningPending || j.Version != 4 || j.Attempt.ID != "attempt") {
			t.Fatal("missing attempt")
		}
		return e
	}), nil)
	before := quotaCounts(t, q.h.f.s)
	again, e := gate.Commit(context.Background(), state, "attempt")
	checkError(t, e, core.ErrSigningUncertain)
	if !reflect.DeepEqual(again, signing.SignatureGateCommit{}) {
		t.Fatal("fresh permission on retry")
	}
	_, e = gate.Commit(context.Background(), state, "another-attempt")
	checkError(t, e, core.ErrSigningUncertain)
	if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
		t.Fatal("duplicate gate")
	}
	fake := commit
	fake.JournalHeadHash[0] ^= 1
	if gate.Current(context.Background(), state, fake) == nil {
		t.Fatal("caller forged committed flag")
	}
	p.Job.Version = 4
	cancel := abortRequest(t, q.h.f, p, evm.AbortCancel, "abort-after-gate")
	_, e = q.service.Abort(context.Background(), q.lease, abortService(t, q.h.f, nil), cancel)
	checkError(t, e, core.ErrInvalidTransition)
	_, e = q.service.Resolve(context.Background(), signing.SigningReference{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
	checkError(t, e, core.ErrAuthorizationDenied)
}
func TestQuotaGateEveryWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_entries", "transaction_jobs_v2", "exposure_receipts", "signing_gate_records", "audit_heads", "signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records"} {
		t.Run(table, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "gate-fault")
			before := quotaCounts(t, q.h.f.s)
			event := "INSERT"
			if table == "quota_heads" || table == "quota_entries" || table == "transaction_jobs_v2" || table == "audit_heads" || table == "critical_journal_heads" {
				event = "UPDATE"
			}
			_, e := q.h.f.s.db.Exec("CREATE TRIGGER fail_gate BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			gate, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			commit, e := gate.Commit(context.Background(), state, "attempt")
			if e == nil || !reflect.DeepEqual(commit, signing.SignatureGateCommit{}) {
				t.Fatal("partial commit permitted signing")
			}
			if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
				t.Fatal("partial gate")
			}
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				j, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
				if e == nil && j.State != job.AgentConfirmed {
					t.Fatal("attempt escaped rollback")
				}
				return e
			}), nil)
		})
	}
}
func TestQuotaGateCommitUnknownNeverReturnsPermission(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "unknown-gate")
			gate, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			native := q.h.f.s.connector.native
			q.h.f.s.db.SetMaxIdleConns(0)
			if mode == "commit" {
				q.h.f.s.connector.native = commitAckDriver{native}
			} else {
				q.h.f.s.connector.native = beforeCommitFailureDriver{native}
			}
			out, e := gate.Commit(context.Background(), state, "attempt")
			checkError(t, e, core.ErrCommitUnknown)
			if !reflect.DeepEqual(out, signing.SignatureGateCommit{}) {
				t.Fatal("unknown execution permission")
			}
			q.h.f.s.connector.native = native
			e = q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { _, e := tx.Quota().Exposure(tx.Context(), p.Job.Ref); return e })
			if mode == "commit" {
				checkError(t, e, nil)
				_, e = gate.Commit(context.Background(), state, "attempt")
				checkError(t, e, core.ErrSigningUncertain)
			} else {
				checkError(t, e, core.ErrNotFound)
				_, e = gate.Commit(context.Background(), state, "attempt")
				checkError(t, e, nil)
			}
		})
	}
}

type quotaCommitBarrier struct {
	base           storage.UnitOfWork
	ready, release chan struct{}
	once           sync.Once
}

func (b *quotaCommitBarrier) WithinTransaction(ctx context.Context, fn func(storage.TxPorts) error) error {
	return b.base.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := fn(tx); e != nil {
			return e
		}
		b.once.Do(func() {
			close(b.ready)
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		})
		return ctx.Err()
	})
}
func TestQuotaGateCannotPublishBeforeOuterCommit(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	_, state := reservedQuota(t, q, "barrier")
	b := &quotaCommitBarrier{base: q.h.f.s, ready: make(chan struct{}), release: make(chan struct{})}
	q.d.Store = b
	s, e := quotaapp.New(q.d)
	checkError(t, e, nil)
	gate, e := s.LocalHDGate(q.lease)
	checkError(t, e, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := gate.Commit(ctx, state, "attempt"); done <- e }()
	select {
	case <-b.ready:
	case <-ctx.Done():
		t.Fatal("gate did not reach commit boundary")
	}
	select {
	case e := <-done:
		t.Fatal("published before COMMIT", e)
	default:
	}
	close(b.release)
	checkError(t, <-done, nil)
}
func TestQuotaGateCurrentRechecksRevocationAndKeepsExposure(t *testing.T) {
	for _, mode := range []string{"wallet", "agent", "device", "policy", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "gate-current")
			gate, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			commit, e := gate.Commit(context.Background(), state, "attempt")
			checkError(t, e, nil)
			switch mode {
			case "wallet":
				checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
					w, e := tx.Wallets().Get(tx.Context(), p.Job.Ref.Wallet)
					if e != nil {
						return e
					}
					old := w.Version
					w.State = core.WalletLocked
					w.RecordVersion = bump(w.RecordVersion)
					return tx.Wallets().CompareAndSet(tx.Context(), old, w)
				}), nil)
			case "agent":
				checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
					a, e := tx.Identity().GetAgent(tx.Context(), q.h.f.agent.Ref)
					if e != nil {
						return e
					}
					old := a.Version
					a.Status = identity.CredentialRevoked
					a.RecordVersion = bump(a.RecordVersion)
					return tx.Identity().CompareAndSetAgent(tx.Context(), old, a)
				}), nil)
			case "device":
				checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
					a, e := tx.Identity().GetDevice(tx.Context(), identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: q.lease.InstanceID, DeviceID: q.keys.authority.DeviceID}, CredentialVersion: 1})
					if e != nil {
						return e
					}
					old := a.Version
					a.Status = identity.CredentialRevoked
					a.RecordVersion = bump(a.RecordVersion)
					return tx.Identity().CompareAndSetDevice(tx.Context(), old, a)
				}), nil)
			case "policy":
				f := q.h.next(t)
				f.Rules.TransactionCount--
				q.h.activate(t, f)
			case "expiry":
				q.d.Now = func() time.Time { return state.ExpiresAt.Add(time.Second) }
				s, e := quotaapp.New(q.d)
				checkError(t, e, nil)
				gate, e = s.LocalHDGate(q.lease)
				checkError(t, e, nil)
			}
			if e = gate.Current(context.Background(), state, commit); e == nil {
				t.Fatal("stale execution remained valid")
			}
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
				if e == nil && v.State != quota.Exposed {
					t.Fatal("revocation released risk")
				}
				return e
			}), nil)
		})
	}
}
func TestQuotaGateRejectsMPCAndCallerCommitments(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	_, state := reservedQuota(t, q, "gate-shape")
	for _, mode := range []string{"mpc", "fake-mpc", "hash", "plan"} {
		request := exposureRequest(state, "attempt")
		switch mode {
		case "mpc":
			request.Mode = core.WalletMPC2of2
			request.MPC = &quota.MPCCheckpoint{SessionID: "session", ActiveConfigID: "config", Hash: [32]byte{1}}
		case "fake-mpc":
			request.MPC = &quota.MPCCheckpoint{SessionID: "session", ActiveConfigID: "config", Hash: [32]byte{1}}
		case "hash":
			request.AuthorizationHash[0] ^= 1
		case "plan":
			request.PlanHash[0] ^= 1
		}
		out, e := q.service.LockExposure(context.Background(), q.lease, request)
		if e == nil || !reflect.DeepEqual(out, quota.GateRecord{}) {
			t.Fatal(mode, "accepted")
		}
	}
}

func TestQuotaGateAndCancellationSerializeOneOutcome(t *testing.T) {
	for i := 0; i < 8; i++ {
		q := newQuotaFixture(t)
		q.h.activate(t, q.h.fields)
		p, state := reservedQuota(t, q, "race-gate")
		p.Job.Version = 3
		request := abortRequest(t, q.h.f, p, evm.AbortCancel, "race-cancel")
		aborter := abortService(t, q.h.f, nil)
		gate, e := q.service.LocalHDGate(q.lease)
		checkError(t, e, nil)
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() { <-start; _, e := gate.Commit(context.Background(), state, "attempt"); results <- e }()
		go func() {
			<-start
			_, e := q.service.Abort(context.Background(), q.lease, aborter, request)
			results <- e
		}()
		close(start)
		a, b := <-results, <-results
		if (a == nil) == (b == nil) {
			t.Fatal("not mutually exclusive", a, b)
		}
		checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
			if e != nil {
				return e
			}
			if v.State != quota.Exposed && v.State != quota.Released {
				t.Fatal("lost race outcome")
			}
			_, e = tx.Quota().Authorization(tx.Context(), p.Job.Ref)
			return e
		}), nil)
	}
}
func TestQuotaGateExpiredReservationCannotCreateAttempt(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p, state := reservedQuota(t, q, "expired-gate")
	before := quotaCounts(t, q.h.f.s)
	q.d.Now = func() time.Time { return state.ExpiresAt.Add(time.Second) }
	s, e := quotaapp.New(q.d)
	checkError(t, e, nil)
	gate, e := s.LocalHDGate(q.lease)
	checkError(t, e, nil)
	out, e := gate.Commit(context.Background(), state, "attempt")
	if e == nil || !reflect.DeepEqual(out, signing.SignatureGateCommit{}) {
		t.Fatal("expired gate")
	}
	if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
		t.Fatal("expired gate wrote")
	}
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
		if e == nil && v.State != quota.Reserved {
			t.Fatal("expiry silently freed quota")
		}
		return e
	}), nil)
}

func TestQuotaGateGenericCASCannotRegisterAttempt(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p, _ := reservedQuota(t, q, "no-generic-gate")
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		current, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		next := current
		next.State = job.SigningPending
		next.Attempt = job.SigningAttempt{ID: "fake", AuthorizationReceiptID: p.Job.Ref.RequestID, ReservationID: p.Job.Ref.RequestID}
		next.Version++
		next.UpdatedAt = time.Now().UTC()
		return tx.Transactions().CompareAndSet(tx.Context(), current.Expected(), next, job.Progress)
	}), core.ErrInvalidTransition)
}

func TestQuotaLinkedAuditChecksAfterWrite(t *testing.T) {
	ctx := context.Background()
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p, state := reservedQuota(t, q, "audit-read")
	gate, err := q.service.LocalHDGate(q.lease)
	checkError(t, err, nil)
	_, err = gate.Commit(ctx, state, "attempt")
	checkError(t, err, nil)
	tx, err := q.h.f.s.db.Begin()
	checkError(t, err, nil)
	defer tx.Rollback()
	_, err = readAuthorization(ctx, tx, p.Job.Ref, true)
	checkError(t, err, nil)
	// Re-reading after a write in this same transaction must detect both
	// damaged links. A transaction-wide cache would miss these changes.
	for _, event := range []string{"gate", "auth"} {
		for _, table := range []string{"signed_audit_events", "signed_critical_records"} {
			_, err = tx.Exec("SAVEPOINT corrupt")
			checkError(t, err, nil)
			_, err = tx.Exec("UPDATE "+table+" SET encoded=x'01' WHERE event_id=?", quota.EventID(p.Job.Ref, event))
			checkError(t, err, nil)
			_, err = readAuthorization(ctx, tx, p.Job.Ref, true)
			checkError(t, err, core.ErrStorageFailure)
			_, err = tx.Exec("ROLLBACK TO corrupt")
			checkError(t, err, nil)
		}
	}
}
