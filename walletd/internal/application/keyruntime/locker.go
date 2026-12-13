package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type instanceLocker struct{ r *KeyRuntime }

type walletLocker struct{ r *KeyRuntime }

var _ keyports.InstanceLocker = instanceLocker{}

var _ keyports.WalletLocker = walletLocker{}

func (l walletLocker) ValidatePolicy(p secretmodel.UnlockPolicy) error {
	_, err := p.Resolve(secretmodel.ScopeWallet, l.r.opts.WalletLimits)
	return err
}

func (l instanceLocker) ValidatePolicy(p secretmodel.UnlockPolicy) error {
	_, err := p.Resolve(secretmodel.ScopeInstance, l.r.opts.InstanceLimits)
	return err
}

func freshLeaseToken(source cryptoports.EntropySource) (token [32]byte, err error) {
	n, err := source.Read(token[:])
	if err != nil || n != len(token) || token == [32]byte{} {
		clear(token[:])
		return token, domaincore.ErrEntropyFailure
	}
	return token, nil
}

func (l instanceLocker) Unseal(ctx context.Context, id domaincore.InstanceID, req secretmodel.UnlockRequest) (lease secretmodel.InstanceUnlockLease, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			lease = secretmodel.InstanceUnlockLease{}
		}
	}()
	scope := instanceScope(id)
	if err = l.r.checkScope(ctx, scope); err != nil {
		return lease, err
	}
	policy, err := req.Policy.Resolve(secretmodel.ScopeInstance, l.r.opts.InstanceLimits)
	if err != nil {
		return lease, err
	}
	if req.Password.Len() == 0 || req.Password.Len() > secretmodel.MaxPasswordBytes {
		return lease, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	attempt, err := l.r.cache.begin(ctx, scope)
	if err != nil {
		return lease, err
	}
	defer l.r.cache.finish(attempt)
	ctx = attempt.ctx
	before, err := l.r.instances.read(ctx, id, false)
	if err != nil {
		return lease, err
	}
	if before.parent.State != domaincore.InstanceInitialized {
		return lease, domaincore.ErrInvalidTransition
	}
	protector, err := selectKeyProtector(l.r.instances.protectors, before.envelope.WrappedIDK.ProtectorID, req.Password)
	if err != nil {
		return lease, err
	}
	key, err := protector.UnwrapKey(ctx, before.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(before.parent, before.envelope.DataKeyVersion, before.envelope.WrappedIDK.ProtectorID)})
	defer func() { key.Destroy() }()
	if err != nil {
		return lease, err
	}
	if err = ctx.Err(); err != nil {
		return lease, err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return lease, domaincore.ErrSecretCipher
	}
	// Validate BOTH persisted identity seeds before any lease/cache publication.
	// Core-only runtimes have no identity capability; production composition
	// always installs this guard, without a configuration switch to disable it.
	if l.r.identity != nil {
		verified, e := l.r.identity.verifyUnlock(ctx, l.r, before, key)
		if e != nil {
			return lease, e
		}
		attempt.identity = &verified
	}
	token, err := freshLeaseToken(l.r.instances.entropy)
	if err != nil {
		return lease, err
	}
	var published *cachedKey
	accepted := false
	defer func() {
		if !accepted && published != nil {
			l.r.cache.invalidate(published)
		}
	}()
	// Publication is after rechecking metadata in a short transaction. If its
	// completion fails/unknown, revoke this exact entry and return no lease.
	err = l.r.instances.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		latest, e := readInstanceKey(tx.Context(), tx, id, false)
		if e != nil {
			return e
		}
		if latest.parent.Version != before.parent.Version || latest.version != before.version || latest.binding() != before.binding() {
			return domaincore.ErrInvalidLease
		}
		if l.r.identity != nil {
			current, e := readIdentityCheckpoint(tx.Context(), tx, id, l.r.identity.codec, l.r.identity.signatures)
			if e != nil {
				return e
			}
			if attempt.identity == nil {
				return domaincore.ErrInvalidLease
			}
			// Compare the immutable initialization before the one-time v5 bridge.
			beforeIdentity := *attempt.identity
			beforeIdentity.ownerCredential, beforeIdentity.deviceCredential = identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}
			beforeIdentity.activeDeviceSecret, beforeIdentity.activeDeviceSecretVersion = secretmodel.EncryptedSecretEnvelope{}, 0
			if sameIdentityCheckpoint(beforeIdentity, current) != nil {
				return domaincore.ErrInvalidLease
			}
			if e = ensureInitialCredentials(tx.Context(), tx, current); e != nil {
				return e
			}
			if e = l.r.identity.attach(tx.Context(), tx, &current, false); e != nil {
				return e
			}
			if attempt.identity.ownerCredential.Ref.InstanceID != "" && sameIdentityCheckpoint(*attempt.identity, current) != nil {
				return domaincore.ErrInvalidLease
			}
			attempt.identity = &current
		}
		published, e = l.r.cache.publish(attempt, latest.binding(), latest.version, latest.parent.Version, token, policy, key)
		if e == nil {
			key = secretmodel.SecretBytes{}
		} // Ownership transferred to the cache.
		return e
	})
	if err != nil {
		if published != nil {
			l.r.cache.invalidate(published)
		}
		return lease, err
	}
	if ctx.Err() != nil || published.ctx.Err() != nil {
		l.r.cache.invalidate(published)
		return lease, domaincore.ErrInvalidLease
	}
	accepted = true
	return secretmodel.InstanceUnlockLease{InstanceID: id, Token: token}, nil
}

func (l walletLocker) Unlock(ctx context.Context, ref domaincore.WalletRef, req secretmodel.UnlockRequest) (secretmodel.WalletUnlockLease, error) {
	return l.unlock(ctx, ref, req, nil)
}

func (l walletLocker) unlock(ctx context.Context, ref domaincore.WalletRef, req secretmodel.UnlockRequest, grant *authports.MPCUnlockGrant) (lease secretmodel.WalletUnlockLease, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			lease = secretmodel.WalletUnlockLease{}
		}
	}()
	scope := walletScope(ref)
	if err = l.r.checkScope(ctx, scope); err != nil {
		return lease, err
	}
	policy, err := req.Policy.Resolve(secretmodel.ScopeWallet, l.r.opts.WalletLimits)
	if err != nil {
		return lease, err
	}
	if req.Password.Len() == 0 || req.Password.Len() > secretmodel.MaxPasswordBytes {
		return lease, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, walletKeyTimeout)
	defer cancel()
	attempt, err := l.r.cache.begin(ctx, scope)
	if err != nil {
		return lease, err
	}
	defer l.r.cache.finish(attempt)
	ctx = attempt.ctx
	if err = l.r.checkRoot(ctx); err != nil {
		return lease, err
	}
	before, err := l.r.wallets.read(ctx, ref, false)
	if err != nil {
		return lease, err
	}
	if grant != nil && (before.wallet.Mode != domaincore.WalletMPC2of2 || !(before.wallet.State == domaincore.WalletActive && !grant.Recovery || before.wallet.State == domaincore.WalletRecoveryLocked && grant.Recovery)) {
		return lease, domaincore.ErrInvalidTransition
	}
	if err = before.keyAccess(grant != nil && grant.Recovery); err != nil {
		return lease, err
	}
	protector, err := selectKeyProtector(l.r.wallets.protectors, before.envelope.WrappedWDK.ProtectorID, req.Password)
	if err != nil {
		return lease, err
	}
	key, err := protector.UnwrapKey(ctx, before.envelope.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: walletWrapContext(before.parent, ref, before.envelope.DataKeyVersion, before.envelope.WrappedWDK.ProtectorID)})
	defer func() { key.Destroy() }()
	if err != nil {
		return lease, err
	}
	if err = ctx.Err(); err != nil {
		return lease, err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return lease, domaincore.ErrSecretCipher
	}
	token, err := freshLeaseToken(l.r.wallets.entropy)
	if err != nil {
		return lease, err
	}
	if err = l.r.checkRoot(ctx); err != nil {
		return lease, err
	}
	if grant != nil {
		fresh, err := grant.Consume(ctx)
		if err != nil {
			return lease, err
		}
		if !fresh {
			entry, err := l.r.mpcEntry(ctx, ref, grant.ConfigID)
			if err != nil {
				return lease, err
			}
			if entry.mpc.proof != grant.ProofHash {
				return lease, domaincore.ErrInvalidLease
			}
			return secretmodel.WalletUnlockLease{Ref: ref, Token: entry.token}, nil
		}
		attempt.mpc = &cachedMPCGrant{recovery: grant.Recovery, config: grant.ConfigID, proof: grant.ProofHash, check: grant.Check}
	}
	var published *cachedKey
	accepted := false
	defer func() {
		if !accepted && published != nil {
			l.r.cache.invalidate(published)
		}
	}()
	err = l.r.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		latest, e := readWalletKey(tx.Context(), tx, ref, false)
		if e != nil {
			return e
		}
		if latest.keyAccess(grant != nil && grant.Recovery) != nil || latest.parent.Version != before.parent.Version || latest.wallet.Version != before.wallet.Version || latest.version != before.version || latest.binding() != before.binding() {
			return domaincore.ErrInvalidLease
		}
		if grant != nil {
			if e = grant.Check(tx.Context(), tx); e != nil {
				return e
			}
			if !l.r.wallets.now().Before(grant.IssueBefore) {
				return domaincore.ErrAuthenticationExpired
			}
		}
		published, e = l.r.cache.publish(attempt, latest.binding(), latest.version, latest.wallet.Version, token, policy, key)
		if e == nil {
			key = secretmodel.SecretBytes{}
		}
		return e
	})
	if err != nil {
		if published != nil {
			l.r.cache.invalidate(published)
		}
		return lease, err
	}
	if ctx.Err() != nil || published.ctx.Err() != nil {
		l.r.cache.invalidate(published)
		return lease, domaincore.ErrInvalidLease
	}
	accepted = true
	if published.mpc != nil {
		published.mpc.confirmed.Store(true)
	}
	return secretmodel.WalletUnlockLease{Ref: ref, Token: token}, nil
}

func (l instanceLocker) Seal(ctx context.Context, id domaincore.InstanceID) error {
	scope := instanceScope(id)
	if err := l.r.checkScope(ctx, scope); err != nil {
		return err
	}
	return l.r.cache.lock(ctx, scope)
}

func (l walletLocker) Lock(ctx context.Context, ref domaincore.WalletRef) error {
	scope := walletScope(ref)
	if err := l.r.checkScope(ctx, scope); err != nil {
		return err
	}
	return l.r.cache.lock(ctx, scope)
}

func (l instanceLocker) Status(ctx context.Context, id domaincore.InstanceID) (secretmodel.LockStatus, error) {
	scope := instanceScope(id)
	if err := l.r.checkScope(ctx, scope); err != nil {
		return secretmodel.LockStatus{}, err
	}
	entry, err := l.r.cache.current(scope)
	if err != nil || entry == nil {
		return secretmodel.LockStatus{}, err
	}
	if err = l.r.checkRoot(ctx); err != nil {
		return secretmodel.LockStatus{}, err
	}
	current, err := l.r.cache.current(scope)
	if err != nil {
		return secretmodel.LockStatus{}, err
	}
	if current != entry {
		return secretmodel.LockStatus{}, nil
	}
	return entry.status(), nil
}

func (l walletLocker) Status(ctx context.Context, ref domaincore.WalletRef) (secretmodel.LockStatus, error) {
	scope := walletScope(ref)
	if err := l.r.checkScope(ctx, scope); err != nil {
		return secretmodel.LockStatus{}, err
	}
	entry, err := l.r.cache.current(scope)
	if err != nil || entry == nil {
		return secretmodel.LockStatus{}, err
	}
	if err = l.r.checkRoot(ctx); err != nil {
		return secretmodel.LockStatus{}, err
	}
	if entry.mpc != nil {
		if err = entry.mpc.validate(ctx, l.r.wallets.store); err != nil {
			return secretmodel.LockStatus{}, err
		}
	}
	snap, err := l.r.wallets.read(ctx, ref, false)
	if err != nil {
		if staleStorage(err) {
			l.r.cache.invalidate(entry)
		}
		return secretmodel.LockStatus{}, err
	}
	if snap.keyAccess(entry.mpc != nil && entry.mpc.recovery) != nil || snap.wallet.Version != entry.walletVersion || snap.version != entry.credential || snap.binding() != entry.data {
		l.r.cache.invalidate(entry)
		return secretmodel.LockStatus{}, nil
	}
	current, err := l.r.cache.current(scope)
	if err != nil {
		return secretmodel.LockStatus{}, err
	}
	if current != entry {
		return secretmodel.LockStatus{}, nil
	}
	return entry.status(), nil
}
