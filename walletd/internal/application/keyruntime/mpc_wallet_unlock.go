package keyruntime

import (
	"context"
	"sync/atomic"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type cachedMPCGrant struct {
	recovery  bool
	config    [32]byte
	proof     identity.MessageDigest
	check     func(context.Context, storage.TxPorts) error
	confirmed atomic.Bool // readers by wallet/config can see it only after commit
}

func (m *cachedMPCGrant) validate(ctx context.Context, store storage.UnitOfWork) error {
	if !m.confirmed.Load() {
		return core.ErrInvalidLease
	}
	return store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return m.check(tx.Context(), tx) })
}

func (r *KeyRuntime) UnlockMPCWallet(ctx context.Context, grant auth.MPCUnlockGrant, password secret.SecretBytes) (secret.LockStatus, error) {
	if grant.ConfigID == ([32]byte{}) || grant.ProofHash == (identity.MessageDigest{}) || grant.Check == nil || grant.Consume == nil || grant.IssueBefore.IsZero() || grant.Duration < secret.MinUnlockTTL {
		return secret.LockStatus{}, core.ErrInvalidArgument
	}
	purposes := []secret.SecretPurpose{secret.PurposeMPCConfig}
	var role core.NodeRole
	if e := r.wallets.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		m, e := tx.Instances().Get(tx.Context(), grant.Ref.InstanceID)
		if e != nil {
			return e
		}
		role = m.NodeRole
		return nil
	}); e != nil {
		return secret.LockStatus{}, e
	}
	if role == core.RoleLocal {
		purposes = append(purposes, secret.PurposeRawTransaction)
	}
	policy := secret.UnlockPolicy{Duration: grant.Duration, Purposes: purposes}
	lease, err := (walletLocker{r}).unlock(ctx, grant.Ref, secret.UnlockRequest{Password: password, Policy: policy}, &grant)
	if err != nil {
		return secret.LockStatus{}, err
	}
	entry, err := r.mpcEntry(ctx, grant.Ref, grant.ConfigID)
	if err != nil {
		return secret.LockStatus{}, err
	}
	if err = entry.mpc.validate(ctx, r.wallets.store); err != nil {
		return secret.LockStatus{}, err
	}
	if entry.token != lease.Token || entry.ctx.Err() != nil {
		return secret.LockStatus{}, core.ErrInvalidLease
	}
	return entry.status(), nil
}

func (r *KeyRuntime) mpcEntry(ctx context.Context, ref core.WalletRef, config [32]byte) (*cachedKey, error) {
	if err := r.checkScope(ctx, walletScope(ref)); err != nil {
		return nil, err
	}
	if err := r.checkRoot(ctx); err != nil {
		return nil, err
	}
	entry, err := r.cache.current(walletScope(ref))
	if err != nil {
		return nil, err
	}
	if entry == nil || entry.mpc == nil || !entry.mpc.confirmed.Load() {
		return nil, core.ErrWalletLocked
	}
	if entry.mpc.config != config {
		return nil, core.ErrScopeMismatch
	}
	return entry, nil
}

// Trusted MPC callers select the committed Config. The lease token never crosses the wire.
func (r *KeyRuntime) OpenMPCConfigKey(ctx context.Context, ref core.WalletRef, config [32]byte) (secret.WalletKeyHandle, error) {
	entry, err := r.mpcEntry(ctx, ref, config)
	if err != nil {
		return nil, err
	}
	return r.Wallets().Open(ctx, ref, secret.WalletUnlockLease{Ref: ref, Token: entry.token})
}
