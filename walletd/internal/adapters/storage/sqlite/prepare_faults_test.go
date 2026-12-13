//go:build linux || darwin

package sqlite

import (
	"context"
	"errors"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

type prepareReplayFault struct {
	base    authports.ReplayGuard
	store   *Store
	mode    string
	armed   bool
	effects int
}

func (f *prepareReplayFault) Execute(ctx context.Context, p identity.PrincipalContext, q identity.ReplayExecution, effect authports.ReplayEffect) (identity.ReplayResult, error) {
	if !f.armed {
		return f.base.Execute(ctx, p, q, effect)
	}
	f.armed = false
	if f.mode == "commit" || f.mode == "rollback" {
		native := f.store.connector.native
		f.store.db.SetMaxIdleConns(0)
		defer func() { f.store.connector.native = native }()
		if f.mode == "commit" {
			f.store.connector.native = commitAckDriver{native}
		} else {
			f.store.connector.native = beforeCommitFailureDriver{native}
		}
		return f.base.Execute(ctx, p, q, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
			f.effects++
			return effect(c, tx, op)
		})
	}
	return f.base.Execute(ctx, p, q, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		body, e := effect(c, tx, op)
		if e != nil {
			return nil, e
		}
		f.effects++
		if f.mode == "panic" {
			panic("test after all Prepare writes")
		}
		return body, core.ErrInvalidArgument
	})
}
func TestPrepareCommitUnknownAndCallbackFaults(t *testing.T) {
	for _, mode := range []string{"commit", "rollback", "panic", "error"} {
		t.Run(mode, func(t *testing.T) {
			f := newPrepareFixture(t)
			wrapper := &prepareReplayFault{base: f.deps.Replay, store: f.s, mode: mode, armed: true}
			f.deps.Replay = wrapper
			service, e := app.NewEVMPreparer(f.deps)
			checkError(t, e, nil)
			q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "fault-"+mode)
			panicked := false
			func() {
				defer func() {
					if v := recover(); v != nil {
						panicked = true
						if mode != "panic" {
							panic(v)
						}
					}
				}()
				out, e := service.Prepare(context.Background(), q)
				if out.Job != (job.Job{}) {
					t.Fatal("uncertain/failed commit published a result")
				}
				if mode == "commit" || mode == "rollback" {
					checkError(t, e, core.ErrCommitUnknown)
				} else {
					checkError(t, e, core.ErrInvalidArgument)
				}
			}()
			if panicked != (mode == "panic") {
				t.Fatal("panic not propagated/rolled back")
			}
			want := 0
			if mode == "commit" {
				want = 1
			}
			countPrepared(t, f.s, want)
			restored, e := service.Prepare(context.Background(), q)
			checkError(t, e, nil)
			n, _ := restored.Plan.Parameters().Nonce.Uint64()
			if n != 7 {
				t.Fatal("fault consumed a second nonce")
			}
			countPrepared(t, f.s, 1)
		})
	}
}

type prepareHookRPC struct {
	base *nonceRPC
	hook func()
	once sync.Once
}

func (r *prepareHookRPC) Selection() chain.Selection { return r.base.Selection() }
func (r *prepareHookRPC) Header(c context.Context, q evm.BlockRequest) (evm.BlockHeader, error) {
	return r.base.Header(c, q)
}
func (r *prepareHookRPC) Account(c context.Context, a evm.Address, n uint64) (evm.AccountState, error) {
	v, e := r.base.Account(c, a, n)
	r.once.Do(r.hook)
	return v, e
}
func TestPrepareRevalidatesAfterRPCAndRejectsMissingScope(t *testing.T) {
	for _, mode := range []string{"agent-revoked", "wallet-locked", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			f := newPrepareFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hook := func() {
				if mode == "cancelled" {
					cancel()
					return
				}
				checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
					if mode == "agent-revoked" {
						a, e := tx.Identity().GetAgent(tx.Context(), f.agent.Ref)
						if e != nil {
							return e
						}
						old := a.Version
						a.Status = identity.CredentialRevoked
						a.RecordVersion = bump(a.RecordVersion)
						return tx.Identity().CompareAndSetAgent(tx.Context(), old, a)
					}
					w, e := tx.Wallets().Get(tx.Context(), f.source.Ref.Wallet)
					if e != nil {
						return e
					}
					old := w.Version
					w.State = core.WalletLocked
					w.RecordVersion = bump(w.RecordVersion)
					return tx.Wallets().CompareAndSet(tx.Context(), old, w)
				}), nil)
			}
			f.deps.RPC = &prepareHookRPC{base: f.rpc, hook: hook}
			service, e := app.NewEVMPreparer(f.deps)
			checkError(t, e, nil)
			q := f.request(t, f.intent(t, evm.NativeTransfer, 0), mode)
			out, e := service.Prepare(ctx, q)
			if e == nil || out.Job != (job.Job{}) {
				t.Fatal("source change/cancel authorized a Prepare", e)
			}
			countPrepared(t, f.s, 0)
		})
	}
	f := newPrepareFixtureWithScopes(t, []string{"wallet.read"})
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "scope-missing")
	_, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, core.ErrAuthorizationDenied)
	if f.rpc.calls != 0 {
		t.Fatal("denied request queried RPC")
	}
	countPrepared(t, f.s, 0)
}
func TestPrepareConcurrentIdenticalRequestsOnlyOnePlan(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.ERC20Transfer, 0), "concurrent")
	const count = 8
	result := make([]evm.PreparedRecord, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range count {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				out, e := f.service.Prepare(ctx, q)
				if errors.Is(e, core.ErrTransactionInUse) || errors.Is(e, core.ErrAuthenticationUnavailable) || errors.Is(e, core.ErrAuthorizationUnavailable) || errors.Is(e, core.ErrReplayUnavailable) {
					select {
					case <-ctx.Done():
						errs[i] = ctx.Err()
						return
					case <-time.After(time.Millisecond):
						continue
					}
				}
				result[i] = out
				errs[i] = e
				return
			}
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		checkError(t, e, nil)
		if result[i].Job != result[0].Job || !result[i].Plan.Equal(result[0].Plan) {
			t.Fatal("concurrent idem fork")
		}
	}
	countPrepared(t, f.s, 1)
}
func TestPreparedStorageRejectsCorruptEvidenceAndWrongScope(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "storage-check")
	r, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	var escaped storage.TransactionRepository
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		escaped = tx.Transactions()
		bad := r.Job.Ref
		bad.Wallet.WalletID = "other"
		_, e := escaped.GetPrepared(tx.Context(), bad)
		checkError(t, e, core.ErrScopeMismatch)
		return nil
	}), nil)
	out, e := escaped.GetPrepared(context.Background(), r.Job.Ref)
	checkError(t, e, core.ErrTransactionClosed)
	if out.Job != (job.Job{}) {
		t.Fatal("escaped record")
	}
	for _, query := range []string{"UPDATE transaction_plans_v2 SET plan=x'a0'", "UPDATE transaction_plans_v2 SET intent=x'a0'", "UPDATE transaction_plans_v2 SET proof=x'a0'", "DELETE FROM transaction_events_v2", "DELETE FROM transaction_plans_v2", "UPDATE transaction_jobs_v2 SET state='SIGNED'"} {
		tx, e := f.s.db.Begin()
		checkError(t, e, nil)
		_, e = tx.Exec(query)
		checkError(t, e, nil)
		_, e = readPrepared(context.Background(), tx, r.Job.Ref)
		if e == nil {
			t.Fatal("corrupt preparation accepted", query)
		}
		checkError(t, tx.Rollback(), nil)
	}
	// A fresh, validly signed request with the same client RequestID and changed
	// body cannot use the old idempotency key or original nonce.
	conflict := f.request(t, f.intent(t, evm.ERC20Transfer, 0), "storage-check")
	_, e = f.service.Prepare(context.Background(), conflict)
	checkError(t, e, core.ErrIdempotencyConflict)
}

func TestPrepareServerFeeChoiceRespectsSignedCeilingsAndRollsBack(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "fee-ceiling")
	high, _ := evm.ParseUint256("20")
	f.deps.Fees.Native.MaxFeePerGas = high
	bad, e := app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	out, e := bad.Prepare(context.Background(), q)
	checkError(t, e, core.ErrInvalidArgument)
	if out.Job != (job.Job{}) {
		t.Fatal("failed fee choice leaked plan")
	}
	countPrepared(t, f.s, 0)
	// The same signed request remains usable after a definite rollback. Its nonce
	// was not consumed, and a valid server quote can prepare the original intent.
	out, e = f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	n, _ := out.Plan.Parameters().Nonce.Uint64()
	if n != 7 {
		t.Fatal("failed fee selection consumed nonce")
	}
	countPrepared(t, f.s, 1)
}

func TestPrepareQueuedCancellationDoesNotConsumeAnything(t *testing.T) {
	f := newPrepareFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	f.deps.RPC = &prepareHookRPC{base: f.rpc, hook: func() { close(entered); <-release }}
	service, e := app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	first := f.request(t, f.intent(t, evm.NativeTransfer, 0), "queue-first")
	second := f.request(t, f.intent(t, evm.NativeTransfer, 0), "queue-second")
	done := make(chan error, 1)
	go func() { _, e := service.Prepare(context.Background(), first); done <- e }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not reach RPC")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	out, e := service.Prepare(ctx, second)
	checkError(t, e, context.DeadlineExceeded)
	if out.Job != (job.Job{}) {
		t.Fatal("queued request published state")
	}
	unblock()
	select {
	case e := <-done:
		checkError(t, e, nil)
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not finish")
	}
	countPrepared(t, f.s, 1)
}
