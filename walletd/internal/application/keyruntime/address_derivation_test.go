//go:build linux || darwin

package keyruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	walletapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type addressFixture struct {
	r        *KeyRuntime
	store    ports.UnitOfWork
	access   address.Runtime
	service  *address.Allocation
	q        address.Request
	password secret.SecretBytes
}

func newAddressFixture(t *testing.T) addressFixture {
	t.Helper()
	ctx := context.Background()
	r, store, req, _ := deviceRuntimeFixture(t, true, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	creation, e := NewWalletCreationRuntime(r, r.identity.cipher)
	expect(t, e, nil)
	candidates, e := walletapp.NewLocalHDCandidates(creation, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	candidate, e := candidates.ImportMnemonic(ctx, wallet.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "address-create", Lease: lease, Password: req.Password}, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	expect(t, e, nil)
	grant, e := r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, secret.UnlockRequest{Password: req.Password, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed}}})
	expect(t, e, nil)
	access, e := NewAddressDerivationRuntime(r, r.identity.cipher, localhd.BIP32Deriver{})
	expect(t, e, nil)
	q := address.Request{Wallet: candidate.Wallet.Ref, Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, OperationID: "allocate-1", Lease: grant}
	return addressFixture{r: r, store: store, access: access, service: addressService(t, access), q: q, password: req.Password}
}
func addressService(t *testing.T, r address.Runtime) *address.Allocation {
	t.Helper()
	catalog, e := chainapp.NewCatalog(evmadapter.Validator{})
	expect(t, e, nil)
	s, e := address.NewLocalHDDerivation(r, catalog, localhd.KeyCapabilities(), evmadapter.AllocationAddressCodec{}, evm.DefaultAllocationPrefix(), time.Now)
	expect(t, e, nil)
	return s
}

// Only tests wrap the fixed runtime; production composition exposes no hook.
type observedAddressRuntime struct {
	address.Runtime
	calls       atomic.Int32
	derives     atomic.Int32
	begins      atomic.Int32
	afterDerive func(address.Session)
	commitFault error
	rollback    bool
}

func (r *observedAddressRuntime) BeginAddressDerivation(ctx context.Context, ref core.WalletRef, lease secret.WalletUnlockLease) (address.Session, error) {
	r.begins.Add(1)
	s, e := r.Runtime.BeginAddressDerivation(ctx, ref, lease)
	if e != nil {
		return nil, e
	}
	return &observedAddressSession{Session: s, r: r}, nil
}

type observedAddressSession struct {
	address.Session
	r *observedAddressRuntime
}

func (s *observedAddressSession) DerivePublic(p wallet.DerivationPath) (wallet.DerivedPublicKey, error) {
	s.r.derives.Add(1)
	v, e := s.Session.DerivePublic(p)
	if e == nil && s.r.afterDerive != nil {
		s.r.afterDerive(s.Session)
	}
	return v, e
}
func (r *observedAddressRuntime) WithinTransaction(ctx context.Context, f func(ports.TxPorts) error) error {
	n := r.calls.Add(1)
	e := r.Runtime.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		e := f(tx)
		if e == nil && n == 2 && r.rollback {
			return core.ErrStorageFailure
		}
		return e
	})
	if e == nil && n == 2 && r.commitFault != nil {
		return r.commitFault
	}
	return e
}
func assertNoAddresses(t *testing.T, f addressFixture) {
	t.Helper()
	expect(t, f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		v, e := tx.Addresses().List(tx.Context(), f.q.Wallet, storage.PageRequest{Limit: 100})
		if e != nil {
			return e
		}
		if len(v) != 0 {
			t.Fatal("rejected work persisted an address")
		}
		return nil
	}), nil)
}

func TestAddressDerivationKnownMnemonicIdempotencyAndPublicReads(t *testing.T) {
	f := newAddressFixture(t)
	ctx := context.Background()
	observed := &observedAddressRuntime{Runtime: f.access}
	s := addressService(t, observed)
	first, e := s.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	if first.NormalizedAddress != "0x9858effd232b4033e47d90003d41ec34ecaeda94" || first.Path.String() != "m/44'/60'/0'/0/0" || first.Index != 0 {
		t.Fatal("known EVM mnemonic/path mismatch")
	}
	second, e := s.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	if second != first || observed.derives.Load() != 1 {
		t.Fatal("retry allocated/derived again")
	}
	byID, e := s.GetAddress(ctx, first.Ref)
	expect(t, e, nil)
	if byID != first {
		t.Fatal("lookup changed record")
	}
	f.q.OperationID = "allocate-2"
	next, e := s.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	if next.Index != 1 || next.NormalizedAddress == first.NormalizedAddress {
		t.Fatal("index not advanced")
	}
	list, e := s.ListAddresses(ctx, f.q.Wallet, storage.PageRequest{Limit: 100})
	expect(t, e, nil)
	if len(list) != 2 {
		t.Fatal("listing missing")
	}
	// Same operation with a different complete chain body is a conflict.
	f.q.OperationID = first.OperationID
	f.q.Selection.Chain.Reference = "10"
	out, e := s.DeriveAddress(ctx, f.q)
	expect(t, e, core.ErrIdempotencyConflict)
	if out != (model.Record{}) {
		t.Fatal("conflicting result escaped")
	}
	f.q.OperationID = "allocate-other-chain"
	out, e = s.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	if out.Index != 0 || out.NormalizedAddress != first.NormalizedAddress || out.Scope.Selection.Chain.Reference != "10" {
		t.Fatal("network binding collapsed")
	}
	// Public retrieval does not itself grant key access; no lease encoded.
	raw, e := json.Marshal(f.q)
	expect(t, e, core.ErrSecretEncoding)
	if len(raw) != 0 {
		t.Fatal("request encoded")
	}
}
func TestAddressDerivationConcurrentRetriesAndDistinctRequests(t *testing.T) {
	f := newAddressFixture(t)
	observed := &observedAddressRuntime{Runtime: f.access}
	s := addressService(t, observed)
	const count = 6
	var wg sync.WaitGroup
	results := make(chan model.Record, count)
	errs := make(chan error, count)
	for range count {
		wg.Go(func() { v, e := s.DeriveAddress(context.Background(), f.q); results <- v; errs <- e })
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		expect(t, e, nil)
	}
	var first model.Record
	for v := range results {
		if first == (model.Record{}) {
			first = v
		}
		if v != first {
			t.Fatal("same key yielded different records")
		}
	}
	if observed.derives.Load() != 1 {
		t.Fatal("concurrent retries derived again")
	}
	// Distinct operations on the same service serialize allocation, not crypto DB
	// callbacks; no nested transaction or lost index is permitted.
	results = make(chan model.Record, count)
	errs = make(chan error, count)
	for i := range count {
		q := f.q
		q.OperationID = core.OperationID("distinct-" + string(rune('a'+i)))
		wg.Go(func() { v, e := s.DeriveAddress(context.Background(), q); results <- v; errs <- e })
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		expect(t, e, nil)
	}
	seen := map[uint32]bool{}
	for v := range results {
		if seen[v.Index] || v.Index < 1 || v.Index > count {
			t.Fatal("duplicate/skipped index")
		}
		seen[v.Index] = true
	}
}
func TestAddressDerivationCommitUnknownReconcilesAndRollbackDoesNotConsume(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown", true: "rollback"}[rollback], func(t *testing.T) {
			f := newAddressFixture(t)
			observed := &observedAddressRuntime{Runtime: f.access, commitFault: core.ErrCommitUnknown, rollback: rollback}
			s := addressService(t, observed)
			out, e := s.DeriveAddress(context.Background(), f.q)
			want := error(core.ErrCommitUnknown)
			if rollback {
				want = core.ErrStorageFailure
			}
			expect(t, e, want)
			if out != (model.Record{}) {
				t.Fatal("uncommitted/unknown result escaped")
			}
			if rollback {
				assertNoAddresses(t, f)
			}
			out, e = s.DeriveAddress(context.Background(), f.q)
			expect(t, e, nil)
			if out.Index != 0 {
				t.Fatal("retry consumed another index")
			}
			expected := int32(1)
			if rollback {
				expected = 2
			}
			if observed.derives.Load() != expected {
				t.Fatal("incorrect unknown/rollback reconciliation")
			}
		})
	}
}
func TestAddressDerivationFinalSnapshotAndTrustRecheck(t *testing.T) {
	for _, subject := range []string{"wallet-version", "owner", "device"} {
		t.Run(subject, func(t *testing.T) {
			f := newAddressFixture(t)
			observed := &observedAddressRuntime{Runtime: f.access}
			observed.afterDerive = func(address.Session) {
				expect(t, f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
					if subject == "wallet-version" {
						v, e := tx.Wallets().Get(tx.Context(), f.q.Wallet)
						if e != nil {
							return e
						}
						old := v.Version
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						return tx.Wallets().CompareAndSet(tx.Context(), old, v)
					}
					if subject == "owner" {
						v, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
						if e != nil {
							return e
						}
						old := v.Version
						v.Version++
						v.Status = identity.CredentialSuspended
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						return tx.Identity().CompareAndSetOwner(tx.Context(), old, v)
					}
					checkpoint, e := f.r.identity.readCheckpoint(tx.Context(), tx, testInstance)
					if e != nil {
						return e
					}
					v := checkpoint.deviceCredential
					old := v.Version
					v.Version++
					v.Status = identity.CredentialSuspended
					v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
					return tx.Identity().CompareAndSetDevice(tx.Context(), old, v)
				}), nil)
			}
			out, e := addressService(t, observed).DeriveAddress(context.Background(), f.q)
			if e == nil || out != (model.Record{}) {
				t.Fatal("stale snapshot returned an address")
			}
			assertNoAddresses(t, f)
		})
	}
}
func TestAddressDerivationLockDrainsAndRevokesSession(t *testing.T) {
	for _, seal := range []bool{false, true} {
		t.Run(map[bool]string{false: "wallet-lock", true: "instance-seal"}[seal], func(t *testing.T) {
			f := newAddressFixture(t)
			observed := &observedAddressRuntime{Runtime: f.access}
			done := make(chan error, 1)
			observed.afterDerive = func(s address.Session) {
				go func() {
					if seal {
						done <- f.r.InstanceLocker().Seal(context.Background(), testInstance)
					} else {
						done <- f.r.WalletLocker().Lock(context.Background(), f.q.Wallet)
					}
				}()
				select {
				case <-s.Context().Done():
				case <-time.After(3 * time.Second):
					t.Fatal("lock did not revoke active session")
				}
			}
			out, e := addressService(t, observed).DeriveAddress(context.Background(), f.q)
			if e == nil || out != (model.Record{}) {
				t.Fatal("revoked session leaked result")
			}
			select {
			case e := <-done:
				expect(t, e, nil)
			case <-time.After(3 * time.Second):
				t.Fatal("lock failed to drain borrow")
			}
			assertNoAddresses(t, f)
		})
	}
}
func TestAddressDerivationRejectsInvalidSelectionBeforePrivateWork(t *testing.T) {
	f := newAddressFixture(t)
	observed := &observedAddressRuntime{Runtime: f.access}
	s := addressService(t, observed)
	for _, edit := range []func(*address.Request){func(q *address.Request) { q.Selection.Chain.Namespace = "other" }, func(q *address.Request) { q.Selection.Profile.RulesVersion++ }, func(q *address.Request) { q.Selection.Chain.Reference = "01" }, func(q *address.Request) { q.Wallet.WalletID = "foreign" }, func(q *address.Request) { q.OperationID = "" }} {
		q := f.q
		edit(&q)
		out, e := s.DeriveAddress(context.Background(), q)
		if e == nil || out != (model.Record{}) {
			t.Fatal("invalid request accepted")
		}
	}
	if observed.begins.Load() != 0 {
		t.Fatal("bad selection reached private runtime")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e := s.DeriveAddress(ctx, f.q)
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	assertNoAddresses(t, f)
}
