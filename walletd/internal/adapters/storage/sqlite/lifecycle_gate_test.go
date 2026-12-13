//go:build linux || darwin

package sqlite

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	replacementapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	replacement "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Public test-key fixture, real signed policy/Agent/Owner proofs and real SQLite
// transactions. Runtime lease/secret draining is tested separately in keyruntime.
type lifecycleFixture struct {
	f       *replacementFixture
	profile string
	p       evm.PreparedRecord
	r       replacement.Record
	ref     job.JobRef
	state   signing.ApprovedSigningState
}

func newLifecycleFixture(t *testing.T, profile string) *lifecycleFixture {
	t.Helper()
	f := newReplacementFixture(t)
	l := &lifecycleFixture{f: f, profile: profile}
	q := f.q
	if profile == "ordinary" {
		l.p, l.state = reservedQuota(t, q, "lifecycle-original")
		l.ref = l.p.Job.Ref
		return l
	}
	if profile == "speedup" {
		l.p = exposedOriginal(t, f, "lifecycle-original")
		l.r = f.prepare(t, l.p, replacement.Speedup, nil, false, "lifecycle-variant", "12", "2")
	} else {
		l.p = q.h.confirmed(t, evm.NativeTransfer, "lifecycle-hole")
		l.p.Job.Version = 3
		_, err := q.service.Abort(context.Background(), q.lease, abortService(t, q.h.f, nil), abortRequest(t, q.h.f, l.p, evm.AbortCancel, "lifecycle-free-hole"))
		checkError(t, err, nil)
		g := f.grant(t, l.p, replacement.Fill, profile == "agent-fill", "lifecycle-grant")
		l.r = f.prepare(t, l.p, replacement.Fill, &g, profile == "owner-fill", "lifecycle-variant", "12", "2")
	}
	l.r = f.confirm(t, l.r, "lifecycle-confirm")
	_, err := f.s.Reserve(context.Background(), q.lease, l.r.Ref)
	checkError(t, err, nil)
	l.r.State, l.r.Version = replacement.Authorized, 4
	l.ref = l.r.Ref
	l.state, err = f.s.Resolve(context.Background(), signing.SigningReference{Wallet: l.ref.Wallet, RequestID: l.ref.RequestID})
	checkError(t, err, nil)
	return l
}

func (l *lifecycleFixture) gate(t *testing.T, uow storage.UnitOfWork, now func() time.Time) signingports.SignatureGate {
	t.Helper()
	if l.profile == "ordinary" {
		d := l.f.q.d
		d.Store = uow
		if now != nil {
			d.Now = now
		}
		s, err := quotaapp.New(d)
		checkError(t, err, nil)
		g, err := s.LocalHDGate(l.f.q.lease)
		checkError(t, err, nil)
		return g
	}
	d := l.f.d
	d.Store = uow
	if now != nil {
		d.Now = now
	}
	s, err := replacementapp.New(d)
	checkError(t, err, nil)
	g, err := s.LocalHDGate(l.f.q.lease, l.f.q.keys.j)
	checkError(t, err, nil)
	return g
}

// Repository CAS is the persistence boundary reached by lifecycle use cases.
// Policy changes below also exercise actual signed activation and Replay.
func (l *lifecycleFixture) change(tx storage.TxPorts, mode string) error {
	c := tx.Context()
	switch mode {
	case "wallet":
		w, err := tx.Wallets().Get(c, l.ref.Wallet)
		if err != nil {
			return err
		}
		old := w.Version
		w.State, w.RecordVersion = core.WalletLocked, bump(w.RecordVersion)
		return tx.Wallets().CompareAndSet(c, old, w)
	case "agent":
		a, err := tx.Identity().GetAgent(c, l.f.q.h.f.agent.Ref)
		if err != nil {
			return err
		}
		old := a.Version
		a.Status, a.RecordVersion = identity.CredentialRevoked, bump(a.RecordVersion)
		return tx.Identity().CompareAndSetAgent(c, old, a)
	case "device":
		a := l.f.q.keys.authority
		d, err := tx.Identity().GetDevice(c, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: a.InstanceID, DeviceID: a.DeviceID}, CredentialVersion: identity.CredentialVersion(a.Version)})
		if err != nil {
			return err
		}
		old := d.Version
		d.Status, d.RecordVersion = identity.CredentialRevoked, bump(d.RecordVersion)
		return tx.Identity().CompareAndSetDevice(c, old, d)
	}
	return core.ErrInvalidArgument
}

func (l *lifecycleFixture) invalidate(t *testing.T, mode string) {
	t.Helper()
	if mode == "policy" {
		fields := l.f.q.h.next(t)
		fields.Rules.TransactionCount--
		l.f.q.h.activate(t, fields)
		return
	}
	checkError(t, l.f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return l.change(tx, mode) }), nil)
}

func (l *lifecycleFixture) entry(t *testing.T) (out quota.Entry) {
	t.Helper()
	checkError(t, l.f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var err error
		out, err = tx.Quota().Get(tx.Context(), l.ref)
		if err != nil {
			return err
		}
		return tx.Quota().Verify(tx.Context(), l.ref)
	}), nil)
	return
}

func (l *lifecycleFixture) abort(t *testing.T) error {
	t.Helper()
	if l.profile == "ordinary" {
		p := l.p
		p.Job.Version = 3
		_, err := l.f.q.service.Abort(context.Background(), l.f.q.lease, abortService(t, l.f.q.h.f, nil), abortRequest(t, l.f.q.h.f, p, evm.AbortCancel, "lifecycle-abort"))
		return err
	}
	_, err := l.f.abort(t, l.r, l.profile == "owner-fill", "lifecycle-abort")
	return err
}

// Pauses BEFORE the real UOW acquires its write lock: invalidation must be
// observed even though the caller already holds a resolved approval snapshot.
type lifecycleBeforeStore struct {
	base           storage.UnitOfWork
	ready, release chan struct{}
	once           sync.Once
}

func (b *lifecycleBeforeStore) WithinTransaction(ctx context.Context, fn func(storage.TxPorts) error) error {
	b.once.Do(func() {
		close(b.ready)
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.base.WithinTransaction(ctx, fn)
}

type lifecycleGateResult struct {
	commit signing.SignatureGateCommit
	err    error
}

type lifecycleExpiryStore struct {
	storage.UnitOfWork
	expire func()
}

func (s lifecycleExpiryStore) WithinTransaction(ctx context.Context, fn func(storage.TxPorts) error) error {
	return s.UnitOfWork.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if err := fn(tx); err != nil {
			return err
		}
		s.expire()
		return nil
	})
}

func TestLifecycleExpiryAtCommitReturnsNoPermissionAndKeepsExposure(t *testing.T) {
	for _, profile := range []string{"ordinary", "speedup", "agent-fill", "owner-fill"} {
		t.Run(profile, func(t *testing.T) {
			l := newLifecycleFixture(t, profile)
			expired := false
			store := lifecycleExpiryStore{l.f.q.h.f.s, func() { expired = true }}
			g := l.gate(t, store, func() time.Time {
				if expired {
					return l.state.ExpiresAt
				}
				return time.Now().UTC()
			})
			out, err := g.Commit(context.Background(), l.state, "expired-at-commit")
			checkError(t, err, core.ErrSigningUncertain)
			if out != (signing.SignatureGateCommit{}) {
				t.Fatal("expired Gate published execution permission")
			}
			if l.entry(t).State != quota.Exposed {
				t.Fatal("expiry at COMMIT discarded risk")
			}
		})
	}
}

func awaitLifecycle(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("lifecycle barrier timed out")
	}
}

func TestLifecycleInvalidationWinsBeforeGateTransaction(t *testing.T) {
	for _, profile := range []string{"ordinary", "speedup", "agent-fill", "owner-fill"} {
		for _, mode := range []string{"wallet", "agent", "device", "policy", "expiry"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				l := newLifecycleFixture(t, profile)
				b := &lifecycleBeforeStore{base: l.f.q.h.f.s, ready: make(chan struct{}), release: make(chan struct{})}
				var release sync.Once
				defer release.Do(func() { close(b.release) })
				expired := false
				g := l.gate(t, b, func() time.Time {
					if expired {
						return l.state.ExpiresAt
					}
					return time.Now().UTC()
				})
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				done := make(chan lifecycleGateResult, 1)
				go func() { c, e := g.Commit(ctx, l.state, "lifecycle-attempt"); done <- lifecycleGateResult{c, e} }()
				awaitLifecycle(t, b.ready)
				if mode == "expiry" {
					expired = true
				} else {
					l.invalidate(t, mode)
				}
				before := replacementCounts(t, l.f.q.h.f.s)
				entry := l.entry(t)
				release.Do(func() { close(b.release) })
				out := <-done
				if profile == "owner-fill" && mode == "agent" {
					// Explicit Owner-only fixed repair authority does not depend on
					// the revoked Agent. Existing scope is neither widened nor lost.
					checkError(t, out.err, nil)
					if l.entry(t).State != quota.Exposed {
						t.Fatal("Owner repair failed to retain risk")
					}
					return
				}
				if out.err == nil || out.commit != (signing.SignatureGateCommit{}) {
					t.Fatal("stale approval passed Gate", out.err)
				}
				if !reflect.DeepEqual(before, replacementCounts(t, l.f.q.h.f.s)) || !reflect.DeepEqual(entry, l.entry(t)) {
					t.Fatal("rejected Gate changed risk or audit state")
				}
			})
		}
	}
}

func TestLifecycleGateWinsAndRevocationCannotReleaseExposure(t *testing.T) {
	for _, profile := range []string{"ordinary", "speedup", "agent-fill", "owner-fill"} {
		for _, mode := range []string{"wallet", "agent", "device", "policy", "expiry"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				l := newLifecycleFixture(t, profile)
				b := &quotaCommitBarrier{base: l.f.q.h.f.s, ready: make(chan struct{}), release: make(chan struct{})}
				var release sync.Once
				defer release.Do(func() { close(b.release) })
				g := l.gate(t, b, nil)
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				done := make(chan lifecycleGateResult, 1)
				go func() { c, e := g.Commit(ctx, l.state, "lifecycle-attempt"); done <- lifecycleGateResult{c, e} }()
				awaitLifecycle(t, b.ready)
				// The real write transaction is held after every Gate write, before
				// COMMIT. A second mutation must not run inside this boundary.
				entered := false
				err := l.f.q.h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { entered = true; return l.change(tx, "wallet") })
				checkError(t, err, core.ErrTransactionInUse)
				if entered {
					t.Fatal("lifecycle mutation interleaved with Gate")
				}
				select {
				case <-done:
					t.Fatal("Gate published before COMMIT")
				default:
				}
				release.Do(func() { close(b.release) })
				out := <-done
				checkError(t, out.err, nil)
				before := l.entry(t)
				if before.State != quota.Exposed {
					t.Fatal("Gate did not lock risk")
				}
				if mode != "expiry" {
					l.invalidate(t, mode)
				} else {
					g = l.gate(t, l.f.q.h.f.s, func() time.Time { return l.state.ExpiresAt })
				}
				err = g.Current(ctx, l.state, out.commit)
				if profile == "owner-fill" && mode == "agent" {
					checkError(t, err, nil)
				} else if err == nil {
					t.Fatal("invalidated committed execution remained current")
				}
				if !reflect.DeepEqual(before, l.entry(t)) {
					t.Fatal("revocation or expiry erased committed exposure")
				}
			})
		}
	}
}

func TestLifecycleCommitUnknownThenRevocationRetainsDurableRisk(t *testing.T) {
	for _, profile := range []string{"ordinary", "speedup", "agent-fill", "owner-fill"} {
		for _, mode := range []string{"wallet", "agent", "device", "policy"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				l := newLifecycleFixture(t, profile)
				g := l.gate(t, l.f.q.h.f.s, nil)
				s := l.f.q.h.f.s
				native := s.connector.native
				s.db.SetMaxIdleConns(0)
				s.connector.native = commitAckDriver{native}
				out, err := g.Commit(context.Background(), l.state, "unknown-lifecycle-attempt")
				s.connector.native = native
				checkError(t, err, core.ErrCommitUnknown)
				if out != (signing.SignatureGateCommit{}) {
					t.Fatal("unknown commit published permission")
				}
				before := l.entry(t)
				if before.State != quota.Exposed {
					t.Fatal("committed exposure lost")
				}
				l.invalidate(t, mode)
				if !reflect.DeepEqual(before, l.entry(t)) {
					t.Fatal("unknown risk released by lifecycle change")
				}
				out, err = g.Commit(context.Background(), l.state, "new-lifecycle-attempt")
				if err == nil || out != (signing.SignatureGateCommit{}) {
					t.Fatal("unknown Gate retried private permission")
				}
			})
		}
	}
}

func TestLifecycleCancelReuseRejectsOldGateAndPreservesNewGeneration(t *testing.T) {
	for _, profile := range []string{"ordinary", "agent-fill", "owner-fill"} {
		t.Run(profile, func(t *testing.T) {
			l := newLifecycleFixture(t, profile)
			b := &lifecycleBeforeStore{base: l.f.q.h.f.s, ready: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			defer release.Do(func() { close(b.release) })
			g := l.gate(t, b, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			done := make(chan lifecycleGateResult, 1)
			go func() {
				out, err := g.Commit(ctx, l.state, "stale-generation-attempt")
				done <- lifecycleGateResult{out, err}
			}()
			awaitLifecycle(t, b.ready)
			checkError(t, l.abort(t), nil)
			c := l.f.q.h.confirmed(t, evm.NativeTransfer, "new-generation")
			if c.Plan.Parameters().Nonce != l.p.Plan.Parameters().Nonce {
				t.Fatal("did not reuse safe hole")
			}
			generation := l.p.NonceGeneration
			if profile != "ordinary" {
				generation = l.r.Slot.Generation
			}
			if c.NonceGeneration != generation+1 {
				t.Fatal("generation did not fence old approval")
			}
			before := replacementCounts(t, l.f.q.h.f.s)
			release.Do(func() { close(b.release) })
			out := <-done
			if out.err == nil || out.commit != (signing.SignatureGateCommit{}) {
				t.Fatal("old holder signed after slot reuse")
			}
			if !reflect.DeepEqual(before, replacementCounts(t, l.f.q.h.f.s)) {
				t.Fatal("stale Gate changed new holder")
			}
			checkError(t, l.f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				lease, err := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: c.Job.Ref.Wallet, RequestID: c.Job.Ref.RequestID})
				if err != nil {
					return err
				}
				slot, err := tx.Nonces().Slot(tx.Context(), lease.Account, lease.Nonce)
				if err == nil && (slot.Lease != lease.Ref || slot.Generation != c.NonceGeneration || slot.State != evm.NonceReserved) {
					return errors.New("new nonce owner changed")
				}
				return err
			}), nil)
		})
	}
}

func TestLifecycleGatePreventsCancellationAndNonceReuse(t *testing.T) {
	for _, profile := range []string{"ordinary", "speedup", "agent-fill", "owner-fill"} {
		for _, unknown := range []bool{false, true} {
			name := "known"
			if unknown {
				name = "unknown"
			}
			t.Run(profile+"/"+name, func(t *testing.T) {
				l := newLifecycleFixture(t, profile)
				store := l.f.q.h.f.s
				g := l.gate(t, store, nil)
				native := store.connector.native
				if unknown {
					store.db.SetMaxIdleConns(0)
					store.connector.native = commitAckDriver{native}
				}
				out, err := g.Commit(context.Background(), l.state, "held-nonce-attempt")
				store.connector.native = native
				if unknown {
					checkError(t, err, core.ErrCommitUnknown)
					if out != (signing.SignatureGateCommit{}) {
						t.Fatal("unknown Gate published permission")
					}
				} else {
					checkError(t, err, nil)
				}
				before := l.entry(t)
				if before.State != quota.Exposed {
					t.Fatal("Gate failed to retain risk")
				}
				if l.abort(t) == nil {
					t.Fatal("post-Gate cancellation released executable risk")
				}
				if !reflect.DeepEqual(before, l.entry(t)) {
					t.Fatal("abort changed Exposure")
				}
				next := l.f.q.h.confirmed(t, evm.NativeTransfer, "after-held-slot")
				if next.Plan.Parameters().Nonce == l.p.Plan.Parameters().Nonce {
					t.Fatal("possibly signed nonce was reused")
				}
			})
		}
	}
}
