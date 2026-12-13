//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type policyCommitFault struct {
	storage.UnitOfWork
	target                core.OperationRef
	committed, panicAfter bool
}

func (f policyCommitFault) WithinTransaction(c context.Context, fn func(storage.TxPorts) error) error {
	written := false
	e := f.UnitOfWork.WithinTransaction(c, func(tx storage.TxPorts) error {
		if e := fn(tx); e != nil {
			return e
		}
		_, e := tx.Policies().GetActivation(tx.Context(), f.target)
		if e == nil {
			written = true
			if !f.committed {
				return core.ErrCommitUnknown
			}
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return nil
	})
	if e != nil {
		return e
	}
	if written {
		if f.panicAfter {
			panic("PRIVATE-AFTER-COMMIT")
		}
		return core.ErrCommitUnknown
	}
	return nil
}
func setPolicyReplayStore(t *testing.T, s *PolicyActivations, store storage.UnitOfWork) {
	t.Helper()
	var e error
	s.replay, e = auth.NewReplayGuard(store, auth.AuthenticationOptions{InstanceID: s.r.opts.InstanceID, NodeRole: core.RoleLocal})
	expect(t, e, nil)
}
func policyRef(q policy.ActivationRequest) core.OperationRef {
	scope := q.Signed.Manifest.Fields().Scope
	return core.OperationRef{Scope: core.OperationScope{InstanceID: scope.Wallet.InstanceID, WalletID: scope.Wallet.WalletID}, OperationID: q.OperationID}
}
func retryPolicyCommand(t *testing.T, f *policyFixture, q policy.ActivationRequest) policy.ActivationRequest {
	t.Helper()
	scope := q.Signed.Manifest.Fields().Scope
	q.Authorization = f.rotation.command(t, string(q.OperationID), "policy.write.v1", q.Authorization.Message.Header.BodyHash, identitymodel.MessageResource{Kind: identitymodel.ResourceWallet, InstanceID: scope.Wallet.InstanceID, WalletID: scope.Wallet.WalletID})
	return q
}

func TestPolicyUnknownCommitReconcilesWithoutReapplying(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			f := newPolicyFixture(t, true)
			q := f.request(t, "unknown-policy", f.fields, f.agent, true)
			setPolicyReplayStore(t, f.s, policyCommitFault{UnitOfWork: f.store, target: policyRef(q), committed: committed})
			result, e := f.s.Activate(context.Background(), q)
			expect(t, e, core.ErrCommitUnknown)
			if result != (policy.ActivationResult{}) {
				t.Fatal("uncertain success escaped")
			}
			_, e = f.r.WalletLocker().Unlock(context.Background(), f.fields.Scope.Wallet, secret.UnlockRequest{Password: f.password, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed}}})
			expect(t, e, core.ErrPolicyActivationUncertain)
			_, e = f.r.PasswordChanges().Resolve(context.Background(), walletScope(f.fields.Scope.Wallet), q.OperationID)
			if e == nil {
				t.Fatal("password resolution cleared policy barrier")
			}
			setPolicyReplayStore(t, f.s, f.store)
			resolve := f.resolve(t, "resolve-policy", q)
			resolved, e := f.s.Resolve(context.Background(), resolve)
			expect(t, e, nil)
			if resolved.Applied != committed {
				t.Fatal("wrong reconciliation", resolved)
			}
			f.r.cache.mu.Lock()
			pending := f.r.cache.changes[walletScope(f.fields.Scope.Wallet)]
			f.r.cache.mu.Unlock()
			if pending != nil {
				t.Fatal("resolved barrier retained")
			}
			f.assertLeaseRevoked(t, f.lease)
			if !committed {
				assertNoPolicyCommit(t, f, q)
				q = retryPolicyCommand(t, f, q)
				result, e = f.s.Activate(context.Background(), q)
				expect(t, e, nil)
				if !result.Changed {
					t.Fatal("confirmed rollback did not retry")
				}
			}
		})
	}
}

func TestPolicyExactRetryAndPostCommitPanicResolve(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "panic-after-commit", f.fields, f.agent, true)
	setPolicyReplayStore(t, f.s, policyCommitFault{UnitOfWork: f.store, target: policyRef(q), committed: true, panicAfter: true})
	out, e := f.s.Activate(context.Background(), q)
	expect(t, e, core.ErrPolicyActivationUncertain)
	if out != (policy.ActivationResult{}) {
		t.Fatal("panic returned success")
	}
	setPolicyReplayStore(t, f.s, f.store)
	out, e = f.s.Activate(context.Background(), q)
	expect(t, e, nil)
	if out.PolicyVersion != 1 || out.CredentialVersion != 1 {
		t.Fatal("retry applied again")
	}
	f.r.cache.mu.Lock()
	pending := f.r.cache.changes[walletScope(f.fields.Scope.Wallet)]
	f.r.cache.mu.Unlock()
	if pending != nil {
		t.Fatal("exact retry did not release verified barrier")
	}
}

func TestPolicyCachedNegativeResolutionCannotClearLaterAttempt(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "same-attempt-id", f.fields, f.agent, true)
	setPolicyReplayStore(t, f.s, policyCommitFault{UnitOfWork: f.store, target: policyRef(q)})
	_, e := f.s.Activate(context.Background(), q)
	expect(t, e, core.ErrCommitUnknown)
	setPolicyReplayStore(t, f.s, f.store)
	oldResolution := f.resolve(t, "negative-query", q)
	resolved, e := f.s.Resolve(context.Background(), oldResolution)
	expect(t, e, nil)
	if resolved.Applied {
		t.Fatal("rollback marked applied")
	}
	q = retryPolicyCommand(t, f, q)
	setPolicyReplayStore(t, f.s, policyCommitFault{UnitOfWork: f.store, target: policyRef(q), committed: true})
	_, e = f.s.Activate(context.Background(), q)
	expect(t, e, core.ErrCommitUnknown)
	setPolicyReplayStore(t, f.s, f.store)
	_, e = f.s.Resolve(context.Background(), oldResolution)
	expect(t, e, core.ErrVersionConflict)
	f.r.cache.mu.Lock()
	pending := f.r.cache.changes[walletScope(f.fields.Scope.Wallet)]
	f.r.cache.mu.Unlock()
	if pending == nil || !pending.uncertain {
		t.Fatal("stale negative query released later barrier")
	}
	resolved, e = f.s.Resolve(context.Background(), f.resolve(t, "fresh-query", q))
	expect(t, e, nil)
	if !resolved.Applied {
		t.Fatal("fresh resolution missed commit")
	}
}

func TestPolicyActivationDrainsActualSecretUseAndBlocksNewGrants(t *testing.T) {
	f := newPolicyFixture(t, true)
	ctx := context.Background()
	handle, e := f.r.Wallets().Open(ctx, f.lease.Ref, f.lease)
	expect(t, e, nil)
	key, e := handle.Derive(secret.PurposeSeed)
	expect(t, e, nil)
	finish := pausePurposeUse(t, key)
	q := f.request(t, "drain-policy", f.fields, f.agent, true)
	done := make(chan error, 1)
	go func() { _, e := f.s.Activate(ctx, q); done <- e }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		f.r.cache.mu.Lock()
		a := f.r.cache.changes[walletScope(f.fields.Scope.Wallet)]
		f.r.cache.mu.Unlock()
		if a != nil {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("policy barrier not entered")
		case <-ticker.C:
		}
	}
	_, e = f.r.WalletLocker().Unlock(ctx, f.fields.Scope.Wallet, secret.UnlockRequest{Password: f.password, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed}}})
	expect(t, e, core.ErrSecretInUse)
	select {
	case e := <-done:
		t.Fatalf("activation passed active key use: %v", e)
	case <-time.After(25 * time.Millisecond):
	}
	finish()
	handle.Destroy()
	select {
	case e := <-done:
		expect(t, e, nil)
	case <-time.After(5 * time.Second):
		t.Fatal("policy did not drain")
	}
	f.assertLeaseRevoked(t, f.lease)
}

type policyWriteFaultTx struct {
	storage.TxPorts
	panicInstead bool
	cancel       context.CancelFunc
}

func (t policyWriteFaultTx) Policies() storage.PolicyRepository {
	return policyWriteFaultRepo{PolicyRepository: t.TxPorts.Policies(), panicInstead: t.panicInstead, cancel: t.cancel}
}

type policyWriteFaultRepo struct {
	storage.PolicyRepository
	panicInstead bool
	cancel       context.CancelFunc
}

func (r policyWriteFaultRepo) Activate(c context.Context, v policy.ActivationRecord) error {
	if e := r.PolicyRepository.Activate(c, v); e != nil {
		return e
	}
	if r.cancel != nil {
		r.cancel()
		return c.Err()
	}
	if r.panicInstead {
		panic("PRIVATE-POLICY-WRITE")
	}
	return errors.New("PRIVATE-POLICY-WRITE")
}

type policyWriteFaultStore struct {
	storage.UnitOfWork
	panicInstead bool
	cancel       context.CancelFunc
}

func (s policyWriteFaultStore) WithinTransaction(c context.Context, fn func(storage.TxPorts) error) error {
	return s.UnitOfWork.WithinTransaction(c, func(tx storage.TxPorts) error { return fn(policyWriteFaultTx{tx, s.panicInstead, s.cancel}) })
}

func TestPolicyPartialWritesRollbackAllAuthorityAndReplay(t *testing.T) {
	for _, mode := range []string{"error", "panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyFixture(t, true)
			q := f.request(t, "failed-activation", f.fields, f.agent, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fault := policyWriteFaultStore{UnitOfWork: f.store, panicInstead: mode == "panic"}
			if mode == "cancel" {
				fault.cancel = cancel
			}
			setPolicyReplayStore(t, f.s, fault)
			result, e := f.s.Activate(ctx, q)
			if e == nil || result != (policy.ActivationResult{}) {
				t.Fatal("partial activation published", e)
			}
			assertNoPolicyCommit(t, f, q)
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
				if e != nil {
					return e
				}
				if head.Sequence != 1 {
					t.Fatal("rollback consumed Owner chain")
				}
				w, e := tx.Wallets().Get(tx.Context(), f.fields.Scope.Wallet)
				if e != nil {
					return e
				}
				if w.State != core.WalletActive {
					t.Fatal("rollback persisted wallet lock")
				}
				return nil
			}), nil)
			setPolicyReplayStore(t, f.s, f.store)
			_, e = f.s.Activate(context.Background(), q)
			expect(t, e, nil)
		})
	}
}

func TestPolicyActivationReceiptAndOwnerResolutionSurviveRestart(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "restart-policy", f.fields, f.agent, true)
	result, e := f.s.Activate(context.Background(), q)
	expect(t, e, nil)
	expect(t, f.r.Close(context.Background()), nil)
	expect(t, f.store.Close(context.Background()), nil)
	store, e := sqlite.Open(context.Background(), f.options)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, store.Close(context.Background()), nil) })
	r, e := NewIdentityKeyRuntime(store, entropy.System{}, f.r.instances.deriver, f.r.instances.protectors, f.r.identity.cipher, f.r.identity.codec, f.r.identity.signatures, runtimeOptions(), core.RoleLocal)
	expect(t, e, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	sig, e := identity.NewPolicySignatures(f.manifests)
	expect(t, e, nil)
	s, e := NewPolicyActivationService(r, f.manifests, sig, f.bodies)
	expect(t, e, nil)
	rot, e := NewCredentialRotationService(r)
	expect(t, e, nil)
	f.r, f.store, f.s = r, store, s
	f.rotation.r, f.rotation.store, f.rotation.s = r, store, rot
	resolved, e := f.s.Resolve(context.Background(), f.resolve(t, "resolve-after-restart", q))
	expect(t, e, nil)
	if !resolved.Applied || resolved.Activation != result {
		t.Fatal("restart lost policy receipt")
	}
	status, e := r.InstanceLocker().Status(context.Background(), testInstance)
	expect(t, e, nil)
	if status.Unlocked {
		t.Fatal("public reconciliation unsealed instance")
	}
}

func TestPolicyConcurrentOwnerProposalsDoNotForkHistory(t *testing.T) {
	f := newPolicyFixture(t, true)
	first := f.request(t, "policy-race-a", f.fields, f.agent, true)
	fields := f.fields
	fields.Rules = fields.Rules.Clone()
	fields.Rules.TransactionCount--
	second := f.request(t, "policy-race-b", fields, f.agent, true)
	start := make(chan struct{})
	results := make(chan policy.ActivationResult, 2)
	failures := make(chan error, 2)
	var wg sync.WaitGroup
	for _, q := range []policy.ActivationRequest{first, second} {
		wg.Go(func() { <-start; out, e := f.s.Activate(context.Background(), q); results <- out; failures <- e })
	}
	close(start)
	wg.Wait()
	close(results)
	close(failures)
	winners := 0
	for e := range failures {
		if e == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatal("unexpected concurrent winners", winners)
	}
	var winner policy.ActivationResult
	for r := range results {
		if r != (policy.ActivationResult{}) {
			winner = r
		}
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		r, e := tx.Policies().GetCurrent(tx.Context(), f.fields.Scope.Wallet)
		if e != nil {
			return e
		}
		if r.Ref().Version != 1 || r.Hash != winner.ManifestHash {
			t.Fatal("policy forked")
		}
		head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if head.Sequence != 2 {
			t.Fatal("rejected proposal consumed Owner chain")
		}
		a, e := tx.Identity().GetActiveAgent(tx.Context(), f.fields.Scope.Wallet)
		if e == nil && (a.Ref.CredentialVersion != 1 || a.BindingVersion != 1) {
			t.Fatal("binding applied twice")
		}
		return e
	}), nil)
}

func TestPolicyHistoricalActivationResolutionRequiresCurrentOwner(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "policy-old-owner", f.fields, f.agent, true)
	original, e := f.s.Activate(context.Background(), q)
	expect(t, e, nil)
	nextOwner := authenticationPrivate(t, 91)
	rotation := f.rotation.ownerRequest(t, "policy-owner-rotation", nextOwner)
	_, e = f.rotation.s.RotateOwner(context.Background(), rotation)
	expect(t, e, nil)
	f.rotation.owner = nextOwner
	_, e = f.s.Activate(context.Background(), q)
	if e == nil {
		t.Fatal("revoked Owner retrieved through old activation proof")
	}
	resolved, e := f.s.Resolve(context.Background(), f.resolve(t, "new-owner-policy-query", q))
	expect(t, e, nil)
	if !resolved.Applied || resolved.Activation != original {
		t.Fatal("new Owner could not verify old committed evidence")
	}
}
