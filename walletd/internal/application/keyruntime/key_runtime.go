package keyruntime

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type KeyRuntimeOptions struct {
	InstanceID                   domaincore.InstanceID
	InstanceLimits, WalletLimits secretmodel.LeaseLimits
}

// KeyRuntime owns all grants and raw-key caches for one instance. Construct once
// per process/store, close before closing storage. It starts sealed; this does
// not register any API or bypass the future caller-authentication layer.
type KeyRuntime struct {
	instances *InstanceKeys
	wallets   *WalletKeys
	cache     *keyCache
	opts      KeyRuntimeOptions
	identity  *instanceIdentityGuard
}

func NewKeyRuntime(store storageports.UnitOfWork, entropy cryptoports.EntropySource, deriver cryptoports.PurposeKeyDeriver, protectors cryptoports.KeyProtectorRegistry, opts KeyRuntimeOptions) (*KeyRuntime, error) {
	if !opts.InstanceID.Valid() || opts.InstanceLimits.Validate() != nil || opts.WalletLimits.Validate() != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	instances, err := NewInstanceKeyService(store, entropy, deriver, protectors)
	if err != nil {
		return nil, err
	}
	wallets, err := NewWalletKeyService(store, entropy, deriver, protectors)
	if err != nil {
		return nil, err
	}
	r := &KeyRuntime{instances: instances, wallets: wallets, cache: newKeyCache(opts.InstanceID), opts: opts}
	instances.access = instanceCacheAccess{r}
	wallets.access = walletCacheAccess{r}
	return r, nil
}

func (r *KeyRuntime) Instances() keyports.InstanceKeyService { return runtimeInstanceKeys{r} }

func (r *KeyRuntime) Wallets() keyports.WalletKeyService { return runtimeWalletKeys{r} }

func (r *KeyRuntime) InstanceLocker() keyports.InstanceLocker { return instanceLocker{r} }

func (r *KeyRuntime) WalletLocker() keyports.WalletLocker { return walletLocker{r} }

func (r *KeyRuntime) PasswordChanges() keyports.PasswordChanger { return passwordChanger{r} }

func (r *KeyRuntime) Devices() keyports.DeviceKeyService { return deviceKeyService{r} }

func (r *KeyRuntime) Close(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	return r.cache.close(ctx)
}

func (r *KeyRuntime) checkScope(ctx context.Context, scope secretmodel.SecretScope) error {
	if ctx == nil || scope.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	if scope.InstanceID != r.opts.InstanceID {
		return domaincore.ErrScopeMismatch
	}
	return ctx.Err()
}

func instanceScope(id domaincore.InstanceID) secretmodel.SecretScope {
	return secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: id}
}

func walletScope(ref domaincore.WalletRef) secretmodel.SecretScope {
	return secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}
}

func staleStorage(err error) bool {
	return errors.Is(err, domaincore.ErrNotFound) || errors.Is(err, domaincore.ErrScopeMismatch) || errors.Is(err, domaincore.ErrStorageFailure)
}

// Instance expiry/replacement is checked in memory; trust/credential changes
// are also checked before wallet borrows and each raw-key use.
func (r *KeyRuntime) checkRoot(ctx context.Context) error {
	e, err := r.cache.current(r.cache.rootScope())
	if err != nil {
		return err
	}
	if e == nil {
		return domaincore.ErrInstanceSealed
	}
	if r.identity != nil {
		return r.identity.checkEntry(ctx, r, e)
	}
	snap, err := r.instances.read(ctx, r.opts.InstanceID, false)
	if err != nil {
		if staleStorage(err) {
			r.cache.invalidate(e)
		}
		return err
	}
	if snap.parent.State != domaincore.InstanceInitialized || snap.binding() != e.data || snap.version != e.credential || snap.parent.Version != e.walletVersion {
		r.cache.invalidate(e)
		return domaincore.ErrInvalidLease
	}
	if e.ctx.Err() != nil {
		return domaincore.ErrInstanceSealed
	}
	return nil
}

type instanceCacheAccess struct{ runtime *KeyRuntime }

type walletCacheAccess struct{ runtime *KeyRuntime }

type cachedInstanceBorrow struct{ *cacheBorrow }

type cachedWalletBorrow struct{ *cacheBorrow }

func (a instanceCacheAccess) borrow(ctx context.Context, l secretmodel.InstanceUnlockLease) (instanceKeyBorrow, error) {
	if err := a.runtime.checkScope(ctx, instanceScope(l.InstanceID)); err != nil {
		return nil, err
	}
	b, err := a.runtime.cache.borrow(ctx, instanceScope(l.InstanceID), l.Token)
	if err != nil {
		return nil, err
	}
	b.preflight = a.runtime.checkRoot
	return &cachedInstanceBorrow{b}, nil
}

func (a walletCacheAccess) borrow(ctx context.Context, l secretmodel.WalletUnlockLease) (walletKeyBorrow, error) {
	if err := a.runtime.checkScope(ctx, walletScope(l.Ref)); err != nil {
		return nil, err
	}
	if err := a.runtime.checkRoot(ctx); err != nil {
		return nil, err
	}
	b, err := a.runtime.cache.borrow(ctx, walletScope(l.Ref), l.Token)
	if err != nil {
		return nil, err
	}
	b.preflight = a.runtime.checkRoot
	return &cachedWalletBorrow{b}, nil
}

func (b *cachedInstanceBorrow) binding() instanceBorrowBinding {
	e := b.entry
	return instanceBorrowBinding{lease: secretmodel.InstanceUnlockLease{InstanceID: e.data.Scope.InstanceID, Token: e.token}, data: e.data, credentialVersion: e.credential, issuedAt: e.issued, expiresAt: e.expires, purposes: e.policy.Purposes}.clone()
}

func (b *cachedWalletBorrow) binding() walletBorrowBinding {
	e := b.entry
	return walletBorrowBinding{lease: secretmodel.WalletUnlockLease{Ref: domaincore.WalletRef{InstanceID: e.data.Scope.InstanceID, WalletID: e.data.Scope.WalletID}, Token: e.token}, data: e.data, credentialVersion: e.credential, walletVersion: e.walletVersion, issuedAt: e.issued, expiresAt: e.expires, purposes: e.policy.Purposes}.clone()
}

// Real cache borrows revoke the whole grant on observed stale metadata. Test
// doubles from the earlier service steps need not implement this optional hook.
func invalidateKeyBorrow(b any) {
	if revoker, ok := b.(interface{ invalidate() }); ok {
		revoker.invalidate()
	}
}

// Lifecycle wrappers register potentially secret-producing service work so
// Close cancels it and waits for cleanup. Open lifetime is tracked by its borrow;
// its caller context must survive return so it cannot use a deferred work cancel.
type runtimeInstanceKeys struct{ r *KeyRuntime }

type runtimeWalletKeys struct{ r *KeyRuntime }

func (s runtimeInstanceKeys) Create(ctx context.Context, id domaincore.InstanceID, q secretmodel.InstanceKeyProtectionRequest) (secretmodel.InstanceKeyEnvelope, error) {
	if err := s.r.checkScope(ctx, instanceScope(id)); err != nil {
		return secretmodel.InstanceKeyEnvelope{}, err
	}
	if err := s.r.cache.checkChangeScope(instanceScope(id)); err != nil {
		return secretmodel.InstanceKeyEnvelope{}, err
	}
	work, err := s.r.cache.startWork(ctx)
	if err != nil {
		return secretmodel.InstanceKeyEnvelope{}, err
	}
	defer s.r.cache.finishWork(work)
	return s.r.instances.Create(work.ctx, id, q)
}

func (s runtimeInstanceKeys) Open(ctx context.Context, id domaincore.InstanceID, l secretmodel.InstanceUnlockLease) (secretmodel.InstanceKeyHandle, error) {
	return s.r.instances.Open(ctx, id, l)
}

func (s runtimeWalletKeys) Create(ctx context.Context, ref domaincore.WalletRef, q secretmodel.WalletKeyProtectionRequest) (secretmodel.WalletKeyEnvelope, error) {
	if err := s.r.checkScope(ctx, walletScope(ref)); err != nil {
		return secretmodel.WalletKeyEnvelope{}, err
	}
	if err := s.r.cache.checkChangeScope(walletScope(ref)); err != nil {
		return secretmodel.WalletKeyEnvelope{}, err
	}
	work, err := s.r.cache.startWork(ctx)
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, err
	}
	defer s.r.cache.finishWork(work)
	return s.r.wallets.Create(work.ctx, ref, q)
}

func (s runtimeWalletKeys) Open(ctx context.Context, ref domaincore.WalletRef, l secretmodel.WalletUnlockLease) (secretmodel.WalletKeyHandle, error) {
	return s.r.wallets.Open(ctx, ref, l)
}

// ReadWalletLease never returns a bearer lease or opens key material.
func (r *KeyRuntime) ReadWalletLease(ctx context.Context, ref domaincore.WalletRef) domaincore.NodeLeaseView {
	view := domaincore.UnknownLease()
	instance, err := r.InstanceLocker().Status(ctx, ref.InstanceID)
	if err != nil {
		return view
	}
	view.ObservedAt = time.Now().UnixMilli()
	if !instance.Unlocked {
		view.Instance = "SEALED"
		view.Wallet = "LOCKED"
		return view
	}
	view.Instance = "UNSEALED"
	if instance.ExpiresAt.IsZero() {
		view.InstanceLifetime = "until_sealed_or_exit"
	} else {
		view.InstanceLifetime = "lease"
		view.InstanceExpiresAt = instance.ExpiresAt.UnixMilli()
	}
	wallet, err := r.WalletLocker().Status(ctx, ref)
	if err != nil {
		return view
	}
	view.Wallet = "LOCKED"
	if wallet.Unlocked {
		entry, e := r.cache.current(walletScope(ref))
		if e != nil {
			view.Wallet = "UNKNOWN"
			return view
		}
		if entry == nil || entry.mpc != nil && (!entry.mpc.confirmed.Load() || entry.mpc.recovery) {
			return view
		}
		view.Wallet = "UNLOCKED"
		view.ExpiresAt = wallet.ExpiresAt.UnixMilli()
	}
	return view
}
