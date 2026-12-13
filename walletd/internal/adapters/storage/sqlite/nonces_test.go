//go:build linux || darwin

package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sort"
	"sync"
	"testing"
	"time"
)

type nonceRPC struct {
	mu                 sync.Mutex
	selection          chain.Selection
	confirmed, pending uint64
	calls              int
	failure            error
	badBlock           bool
}

func (r *nonceRPC) Selection() chain.Selection { r.mu.Lock(); defer r.mu.Unlock(); return r.selection }
func (r *nonceRPC) Header(ctx context.Context, _ evm.BlockRequest) (evm.BlockHeader, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if e := ctx.Err(); e != nil {
		return evm.BlockHeader{}, e
	}
	return evm.BlockHeader{Reference: evm.BlockReference{Number: 42, Hash: [32]byte{4}}}, r.failure
}
func (r *nonceRPC) Account(ctx context.Context, _ evm.Address, _ uint64) (evm.AccountState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if e := ctx.Err(); e != nil {
		return evm.AccountState{}, e
	}
	hash := [32]byte{4}
	if r.badBlock {
		hash[0]++
	}
	return evm.AccountState{At: evm.BlockReference{Number: 42, Hash: hash}, ConfirmedNonce: r.confirmed, PendingNonce: r.pending}, r.failure
}
func (r *nonceRPC) set(c, p uint64) { r.mu.Lock(); defer r.mu.Unlock(); r.confirmed = c; r.pending = p }
func nonceAddress(t *testing.T, s *Store, id string) address.Record {
	t.Helper()
	root := addressParents(t, s, id)
	a := addressFixture(root, "address-"+id, 0)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		c, e := tx.Addresses().Cursor(tx.Context(), a.Scope)
		if e != nil {
			return e
		}
		if e = tx.Addresses().Create(tx.Context(), c, a); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), a.Ref.Wallet)
		if e != nil {
			return e
		}
		for _, state := range []core.WalletState{core.WalletBackupReady, core.WalletCommitting, core.WalletActive} {
			old := w.Version
			w.State = state
			w.RecordVersion = bump(w.RecordVersion)
			if e = tx.Wallets().CompareAndSet(tx.Context(), old, w); e != nil {
				return e
			}
		}
		return nil
	}), nil)
	return a
}
func nonceRequest(a address.Record, id string) app.NonceRequest {
	b := chain.PlanBinding{Selection: a.Scope.Selection, Wallet: a.Ref.Wallet, AddressID: a.Ref.AddressID, KeyRef: a.Scope.KeyRef, RootIdentityHash: a.Scope.RootIdentityHash, BackendID: a.Scope.BackendID, DerivationScheme: a.Scope.Scheme, DerivationPath: a.Path.String()}
	return app.NonceRequest{Job: model.Job{Ref: model.JobRef{Environment: "test", Wallet: a.Ref.Wallet, RequestID: id}, Binding: b, Agent: model.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: a.Ref.Wallet, AgentID: "agent", CredentialVersion: 1}, BindingVersion: 1, KeyID: identity.SigningKeyID{1}}, IntentHash: [32]byte{1}, State: model.IntentReceived, PlanState: model.PlanAbsent, RecordVersion: repoVersion()}, PlanVersion: 1}
}
func nonceCoordinator(t *testing.T, s ports.UnitOfWork, rpc *nonceRPC, now *time.Time) *app.EVMNonceCoordinator {
	t.Helper()
	c, e := app.NewEVMNonceCoordinator(s, rpc, func() time.Time { return *now })
	checkError(t, e, nil)
	return c
}
func reserveNonce(t *testing.T, s *Store, c *app.EVMNonceCoordinator, p *app.NoncePreparation, limit uint64) (out evm.NonceLease) {
	t.Helper()
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { var e error; out, e = c.Lease(tx, p, limit); return e }), nil)
	return
}
func assertNonce(t *testing.T, l evm.NonceLease, want uint64) {
	t.Helper()
	n, e := l.Nonce.Uint64()
	if e != nil || n != want {
		t.Fatal(n, want, e)
	}
}

func TestNonceCoordinatorAllocatesAndReplaysAcrossRestart(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-a")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, confirmed: 7, pending: 9}
	c := nonceCoordinator(t, s, rpc, &now)
	q := nonceRequest(a, "request-1")
	p, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if encoded, e := json.Marshal(p); e == nil || encoded != nil {
		t.Fatal("preparation serialized")
	}
	first := reserveNonce(t, s, c, p, 100)
	assertNonce(t, first, 9)
	p2, e := c.Prepare(context.Background(), nonceRequest(a, "request-2"))
	checkError(t, e, nil)
	assertNonce(t, reserveNonce(t, s, c, p2, 100), 10)
	rpc.set(0, 0)
	// RPC rollback below the managed range is not a proven free interval;
	// reconciliation must resolve it before appending more high nonces.
	p3, e := c.Prepare(context.Background(), nonceRequest(a, "request-3"))
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { _, e := c.Lease(tx, p3, 100); return e }), core.ErrInvalidTransition)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	rpc.failure = evm.ErrRPCUnavailable
	c = nonceCoordinator(t, s, rpc, &now)
	replay, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	got := reserveNonce(t, s, c, replay, 1)
	if got != first {
		t.Fatal("retry changed committed allocation")
	}
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		out, e := tx.Nonces().Get(tx.Context(), first.Ref)
		if e == nil && out != first {
			t.Fatal("stored lease changed")
		}
		return e
	}), nil)
	for _, edit := range []func(*app.NonceRequest){func(q *app.NonceRequest) { q.Job.IntentHash[0]++ }, func(q *app.NonceRequest) { q.Job.Agent.Credential.CredentialVersion++ }, func(q *app.NonceRequest) { q.Job.Agent.BindingVersion++ }, func(q *app.NonceRequest) { q.Job.Agent.KeyID[0]++ }, func(q *app.NonceRequest) { q.Job.Agent.Credential.AgentID = "other" }, func(q *app.NonceRequest) { q.Job.Binding.KeyRef = "different" }} {
		bad := q
		edit(&bad)
		_, e = c.Prepare(context.Background(), bad)
		checkError(t, e, core.ErrIdempotencyConflict)
	}
}
func TestNonceCoordinatorConcurrentRequestsAndIdenticalRetries(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-b")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, confirmed: 7, pending: 7}
	c := nonceCoordinator(t, s, rpc, &now)
	const count = 20
	preparations := make([]*app.NoncePreparation, count)
	for i := range preparations {
		var e error
		preparations[i], e = c.Prepare(context.Background(), nonceRequest(a, fmt.Sprintf("concurrent-%d", i)))
		checkError(t, e, nil)
	}
	values := make([]uint64, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i, p := range preparations {
		wg.Add(1)
		go func(i int, p *app.NoncePreparation) {
			defer wg.Done()
			for {
				var l evm.NonceLease
				e := s.WithinTransaction(ctx, func(tx ports.TxPorts) error { var e error; l, e = c.Lease(tx, p, 100); return e })
				// Store explicitly rejects overlapping callbacks before invocation. Retrying
				// that rejected UOW with the SAME request does not reexecute a callback.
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
				if e == nil {
					values[i], errs[i] = l.Nonce.Uint64()
				}
				return
			}
		}(i, p)
	}
	wg.Wait()
	for _, e := range errs {
		checkError(t, e, nil)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	for i, n := range values {
		if n != 7+uint64(i) {
			t.Fatal("duplicate/gap", values)
		}
	}
	// Both preparations existed before the winner committed; the second returns
	// the original outcome and does not advance the ledger again.
	q := nonceRequest(a, "same-request")
	p1, e := c.Prepare(ctx, q)
	checkError(t, e, nil)
	p2, e := c.Prepare(ctx, q)
	checkError(t, e, nil)
	l1 := reserveNonce(t, s, c, p1, 100)
	l2 := reserveNonce(t, s, c, p2, 100)
	if l1 != l2 {
		t.Fatal("same request allocated twice")
	}
	assertNonce(t, l1, 27)
}
func TestNonceCoordinatorRollbackAndPoisonAfterFirstWrite(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-c")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, pending: 3}
	c := nonceCoordinator(t, s, rpc, &now)
	for _, mode := range []string{"error", "panic", "cancel"} {
		q := nonceRequest(a, "rollback-"+mode)
		p, e := c.Prepare(context.Background(), q)
		checkError(t, e, nil)
		ctx, cancel := context.WithCancel(context.Background())
		func() {
			defer func() {
				if v := recover(); v != nil && mode != "panic" {
					panic(v)
				}
			}()
			e = s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
				provisional, e := c.Lease(tx, p, 100)
				if e != nil {
					return e
				}
				assertNonce(t, provisional, 3)
				switch mode {
				case "panic":
					panic("test-after-nonce")
				case "cancel":
					cancel()
					return nil
				default:
					return core.ErrInvalidArgument
				}
			})
		}()
		cancel()
		if mode == "error" {
			checkError(t, e, core.ErrInvalidArgument)
		}
		if mode == "cancel" {
			checkError(t, e, context.Canceled)
		}
		checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
			_, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: q.Job.Ref.Wallet, RequestID: q.Job.Ref.RequestID})
			return e
		}), core.ErrNotFound)
	}
	q := nonceRequest(a, "insert-fault")
	p, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	_, e = s.db.Exec("CREATE TRIGGER fail_nonce_insert BEFORE INSERT ON nonce_allocations BEGIN SELECT RAISE(ABORT,'test nonce insert'); END")
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		_, e := c.Lease(tx, p, 100)
		checkError(t, e, core.ErrStorageFailure)
		return nil
	}), core.ErrStorageFailure)
	_, e = s.db.Exec("DROP TRIGGER fail_nonce_insert")
	checkError(t, e, nil)
	assertNonce(t, reserveNonce(t, s, c, p, 100), 3)
}
func TestNonceCoordinatorRechecksOwnershipStateAgeAndLimits(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-d")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, pending: 7}
	c := nonceCoordinator(t, s, rpc, &now)
	q := nonceRequest(a, "stale-observation")
	p, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	now = now.Add(31 * time.Second)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		l, e := c.Lease(tx, p, 100)
		if l != (evm.NonceLease{}) {
			t.Fatal("failed lease leaked")
		}
		return e
	}), evm.ErrRPCUnavailable)
	p, e = c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), a.Ref.Wallet)
		if e != nil {
			return e
		}
		old := w.Version
		w.State = core.WalletLocked
		w.RecordVersion = bump(w.RecordVersion)
		if e = tx.Wallets().CompareAndSet(tx.Context(), old, w); e != nil {
			return e
		}
		_, e = c.Lease(tx, p, 100)
		return e
	}), core.ErrInvalidTransition) // lock and failed allocation both roll back
	assertNonce(t, reserveNonce(t, s, c, p, 1), 7)
	p2, e := c.Prepare(context.Background(), nonceRequest(a, "over-limit"))
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { _, e := c.Lease(tx, p2, 1); return e }), core.ErrInvalidTransition)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { _, e := c.Lease(tx, &app.NoncePreparation{}, 1); return e }), core.ErrInvalidArgument)
	for _, edit := range []func(*app.NonceRequest){func(q *app.NonceRequest) { q.Job.Ref.Environment = "other" }, func(q *app.NonceRequest) { q.Job.Binding.RootIdentityHash[0]++ }, func(q *app.NonceRequest) { q.Job.Binding.DerivationPath = "m/44'/60'/0'/0/9" }} {
		bad := nonceRequest(a, "bad-source")
		edit(&bad)
		_, e = c.Prepare(context.Background(), bad)
		if e == nil {
			t.Fatal("source mismatch accepted")
		}
	}
	rpc.badBlock = true
	_, e = c.Prepare(context.Background(), nonceRequest(a, "bad-block"))
	checkError(t, e, evm.ErrRPCResponse)
	rpc.badBlock = false
	rpc.set(9, 8)
	_, e = c.Prepare(context.Background(), nonceRequest(a, "bad-rpc"))
	checkError(t, e, evm.ErrRPCResponse)
	rpc.failure = evm.ErrRPCUnavailable
	_, e = c.Prepare(context.Background(), nonceRequest(a, "rpc-failure"))
	checkError(t, e, evm.ErrRPCUnavailable)
}
func TestNonceReopenAndExactUnsignedStorage(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initializeRepo(t, initialStore, core.RoleLocal)
	a := nonceAddress(t, initialStore, "nonce-e")
	s := reopenBaselineStore(t, initialStore, opts)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&count), nil)
	if count != 0 {
		t.Fatal("reopen created leases")
	}
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, pending: 1<<63 + 123}
	c := nonceCoordinator(t, s, rpc, &now)
	p, e := c.Prepare(context.Background(), nonceRequest(a, "uint64"))
	checkError(t, e, nil)
	l := reserveNonce(t, s, c, p, 100)
	assertNonce(t, l, 1<<63+123)
	rpc.set(^uint64(0)-1, ^uint64(0)-1)
	p, e = c.Prepare(context.Background(), nonceRequest(a, "last-nonce"))
	checkError(t, e, nil)
	assertNonce(t, reserveNonce(t, s, c, p, 100), ^uint64(0)-1)
	rpc.set(0, 0)
	p, e = c.Prepare(context.Background(), nonceRequest(a, "exhausted"))
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		out, e := c.Lease(tx, p, 100)
		if out != (evm.NonceLease{}) {
			t.Fatal("overflow result")
		}
		return e
	}), core.ErrInvalidTransition)
	var escaped ports.NonceRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { escaped = tx.Nonces(); return nil }), nil)
	out, e := escaped.Get(context.Background(), l.Ref)
	checkError(t, e, core.ErrTransactionClosed)
	if out != (evm.NonceLease{}) {
		t.Fatal("escaped record")
	}
}

func TestNonceCommitUnknownReconcilesOriginalRequest(t *testing.T) {
	for _, commits := range []bool{false, true} {
		t.Run(fmt.Sprint(commits), func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, core.RoleLocal)
			a := nonceAddress(t, s, "nonce-f")
			now := time.Now().UTC()
			rpc := &nonceRPC{selection: a.Scope.Selection, pending: 12}
			c := nonceCoordinator(t, s, rpc, &now)
			q := nonceRequest(a, "unknown-commit")
			p, e := c.Prepare(context.Background(), q)
			checkError(t, e, nil)
			native := s.connector.native
			s.db.SetMaxIdleConns(0)
			if commits {
				s.connector.native = commitAckDriver{native}
			} else {
				s.connector.native = beforeCommitFailureDriver{native}
			}
			callbacks := 0
			checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { callbacks++; _, e := c.Lease(tx, p, 100); return e }), core.ErrCommitUnknown)
			if callbacks != 1 {
				t.Fatal("callback retried")
			}
			s.connector.native = native
			checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				old, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: q.Job.Ref.Wallet, RequestID: q.Job.Ref.RequestID})
				if commits {
					checkError(t, e, nil)
					assertNonce(t, old, 12)
				} else {
					checkError(t, e, core.ErrNotFound)
				}
				return nil
			}), nil)
			// Fresh original-ID lookup: committed returns exactly the old allocation;
			// absent reruns only this resource allocation after actual rollback. The
			// enclosing future signing workflow must separately reconcile its Operation.
			again, e := c.Prepare(context.Background(), q)
			checkError(t, e, nil)
			assertNonce(t, reserveNonce(t, s, c, again, 100), 12)
			var count int
			checkError(t, s.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&count), nil)
			if count != 1 {
				t.Fatal("unknown commit duplicated lease")
			}
		})
	}
}

func TestNonceRepositoryOwnershipCASAndCorruptLedger(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-g")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, pending: 7}
	c := nonceCoordinator(t, s, rpc, &now)
	p, e := c.Prepare(context.Background(), nonceRequest(a, "first"))
	checkError(t, e, nil)
	l := reserveNonce(t, s, c, p, 100)
	var cursor evm.NonceCursor
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		var e error
		cursor, e = tx.Nonces().Cursor(tx.Context(), l.Account)
		if e != nil {
			return e
		}
		other := l
		other.Ref.RequestID = "wrong-wallet"
		other.Ref.Wallet.WalletID = "wallet-other"
		other.Nonce, _ = evm.NewNonce(8)
		checkError(t, tx.Nonces().Create(tx.Context(), cursor, other), core.ErrScopeMismatch)
		wrong := l.Account
		wrong.Environment = "other"
		out, e := tx.Nonces().Cursor(tx.Context(), wrong)
		checkError(t, e, core.ErrScopeMismatch)
		if out != (evm.NonceCursor{}) {
			t.Fatal("foreign cursor leaked")
		}
		wrong = l.Account
		wrong.Chain.Namespace = "example"
		_, e = tx.Nonces().Cursor(tx.Context(), wrong)
		checkError(t, e, core.ErrInvalidArgument)
		wrongRef := l.Ref
		wrongRef.Wallet.WalletID = "wallet-other"
		_, e = tx.Nonces().Get(tx.Context(), wrongRef)
		checkError(t, e, core.ErrScopeMismatch)
		stale := cursor
		stale.Next = 0
		stale.Version = 0
		stale.Outstanding = 0
		candidate := l
		candidate.Ref.RequestID = "stale"
		candidate.Nonce, _ = evm.NewNonce(7)
		checkError(t, tx.Nonces().Create(tx.Context(), stale, candidate), core.ErrVersionConflict)
		return nil
	}), nil)
	// Keep a stale observation while a competing request consumes the next slot.
	p2, e := c.Prepare(context.Background(), nonceRequest(a, "second"))
	checkError(t, e, nil)
	reserveNonce(t, s, c, p2, 100)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		candidate := l
		candidate.Ref.RequestID = "old-cursor"
		candidate.Nonce, _ = evm.NewNonce(8)
		return tx.Nonces().Create(tx.Context(), cursor, candidate)
	}), core.ErrVersionConflict)
	for _, sql := range []string{
		"UPDATE nonce_accounts_v2 SET next_nonce=x'0000000000000001'",
		"DELETE FROM nonce_allocations WHERE request_id='first'",
		"DELETE FROM nonce_accounts_v2",
	} {
		// Roll back raw test corruption after proving production readers fail closed.
		tx, e := s.db.Begin()
		checkError(t, e, nil)
		_, e = tx.Exec(sql)
		checkError(t, e, nil)
		_, e = readNonceCursor(context.Background(), tx, l.Account)
		if e == nil {
			t.Fatal("corrupt ledger accepted", sql)
		}
		checkError(t, tx.Rollback(), nil)
	}
}

func TestNonceSchemaRejectsInvalidTimeAndWidth(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-h")
	now := time.Now().UTC()
	c := nonceCoordinator(t, s, &nonceRPC{selection: a.Scope.Selection}, &now)
	p, e := c.Prepare(context.Background(), nonceRequest(a, "constraints"))
	checkError(t, e, nil)
	reserveNonce(t, s, c, p, 100)
	for _, query := range []string{"UPDATE nonce_allocations SET nonce=x'FFFFFFFFFFFFFFFF'", "UPDATE nonce_allocations SET nonce=x'01'", "UPDATE nonce_accounts_v2 SET next_nonce=1.25", "UPDATE nonce_allocations SET created_at='2026-09-31T00:00:00.000000000Z'", "UPDATE nonce_allocations SET state='RELEASED'"} {
		_, e := s.db.Exec(query)
		requireConstraint(t, e)
	}
}

func TestNonceAccountChainSeparationAndGlobalAddressOwnership(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-i")
	now := time.Now().UTC()
	rpc := &nonceRPC{selection: a.Scope.Selection, pending: 4}
	c := nonceCoordinator(t, s, rpc, &now)
	p, e := c.Prepare(context.Background(), nonceRequest(a, "chain-one"))
	checkError(t, e, nil)
	first := reserveNonce(t, s, c, p, 100)
	// Same wallet/address on a different EVM chain is a separate account resource.
	second := a
	second.Ref.AddressID = "address-chain-two"
	second.OperationID = "address-chain-two"
	second.Scope.Selection.Chain.Reference = "2"
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		cursor, e := tx.Addresses().Cursor(tx.Context(), second.Scope)
		if e != nil {
			return e
		}
		return tx.Addresses().Create(tx.Context(), cursor, second)
	}), nil)
	rpc2 := &nonceRPC{selection: second.Scope.Selection, pending: 4}
	c2 := nonceCoordinator(t, s, rpc2, &now)
	p2, e := c2.Prepare(context.Background(), nonceRequest(second, "chain-two"))
	checkError(t, e, nil)
	otherChain := reserveNonce(t, s, c2, p2, 100)
	assertNonce(t, otherChain, 4)
	if otherChain.Account == first.Account {
		t.Fatal("chain namespaces/IDs collapsed")
	}
	// A different wallet cannot register the already owned address on chain one.
	root := addressParents(t, s, "nonce-j")
	duplicate := addressFixture(root, "duplicate-owner", 0)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		cursor, e := tx.Addresses().Cursor(tx.Context(), duplicate.Scope)
		if e != nil {
			return e
		}
		return tx.Addresses().Create(tx.Context(), cursor, duplicate)
	}), core.ErrAlreadyExists)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM nonce_accounts_v2").Scan(&count), nil)
	if count != 2 {
		t.Fatal("second wallet created an account alias")
	}
}
