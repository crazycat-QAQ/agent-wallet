package keyruntime

import (
	"context"

	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	appwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type publicDeriver func(context.Context, mpc.ConfigScope, secret.SecretBytes, identity.MessageDigest, wallet.DerivationPath, wallet.DerivationPath) ([33]byte, error)
type mpcAddressRuntime struct {
	storage.UnitOfWork
	r      *KeyRuntime
	cipher crypto.EnvelopeCipher
	prefix wallet.DerivationPath
	derive publicDeriver
}

func NewMPCAddressRuntime(r *KeyRuntime, cipher crypto.EnvelopeCipher, prefix wallet.DerivationPath, derive publicDeriver) (address.Runtime, error) {
	if r == nil || r.wallets == nil || r.identity == nil || r.identity.role != core.RoleLocal || cipher == nil || prefix.Validate() != nil || derive == nil {
		return nil, core.ErrInvalidArgument
	}
	return &mpcAddressRuntime{r.wallets.store, r, cipher, prefix, derive}, nil
}

type activeShare struct {
	refreshID string
	addressSessionSafety
	r        *KeyRuntime
	ref      core.WalletRef
	entry    *cachedKey
	scope    mpc.ConfigScope
	material wallet.CreationMaterial
	aad      secret.SecretAAD
	ctx      context.Context
	cancel   context.CancelFunc
	stop     func() bool
}

func (r *KeyRuntime) openShare(ctx context.Context, ref core.WalletRef, refreshID string) (*activeShare, error) {
	if e := r.checkScope(ctx, walletScope(ref)); e != nil {
		return nil, e
	}
	s := &activeShare{r: r, ref: ref, refreshID: refreshID}
	err := r.wallets.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rec, mat, e := tx.MPCConfigs().ActiveSource(tx.Context(), ref)
		if e != nil {
			return e
		}
		s.scope, e = mpc.ConfigScopeFor(rec.Descriptor, r.identity.role)
		if e != nil {
			return e
		}
		s.material = mat
		s.aad = appwallet.MPCConfigAAD(rec.Descriptor, s.scope.Role, mat.Config)
		return nil
	})
	if err != nil {
		return nil, err
	}
	entry, err := r.mpcEntry(ctx, ref, s.material.Config)
	if err != nil {
		return nil, err
	}
	s.entry = entry
	s.ctx, s.cancel = context.WithDeadline(ctx, entry.expires)
	s.stop = context.AfterFunc(entry.ctx, s.cancel)
	if err = r.wallets.store.WithinTransaction(s.ctx, s.Check); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *activeShare) Context() context.Context { return s.ctx }
func (s *activeShare) Close()                   { s.stop(); s.cancel() }
func (s *activeShare) Check(tx storage.TxPorts) error {
	return s.check(tx, false)
}

func (s *activeShare) check(tx storage.TxPorts, rootChecked bool) error {
	if e := s.ctx.Err(); e != nil {
		return e
	}
	locked, e := tx.Refresh().Locked(tx.Context(), s.ref)
	if e != nil {
		return e
	}
	if locked {
		if s.refreshID == "" {
			return core.ErrInvalidTransition
		}
		v, e := tx.Refresh().Get(tx.Context(), s.refreshID)
		if e != nil {
			return e
		}
		if v.Descriptor.Scope.WalletID != s.ref.WalletID || v.Statements[5].Step != 0 {
			return core.ErrScopeMismatch
		}
	}
	if !rootChecked {
		if e := s.r.checkCachedRootTx(tx); e != nil {
			return e
		}
	}
	current, e := s.r.cache.current(walletScope(s.ref))
	if e != nil {
		return e
	}
	if current != s.entry || !current.mpc.confirmed.Load() {
		return core.ErrInvalidLease
	}
	snap, e := readWalletKey(tx.Context(), tx, s.ref, false)
	if e != nil {
		return e
	}
	if !(snap.wallet.State == core.WalletActive && !current.mpc.recovery || snap.wallet.State == core.WalletRecoveryLocked && current.mpc.recovery) || snap.wallet.Version != current.walletVersion || snap.version != current.credential || snap.binding() != current.data {
		return core.ErrInvalidLease
	}
	return current.mpc.check(tx.Context(), tx)
}

// CheckMPCConfigLease revalidates the cached Owner grant without opening a
// nested transaction or exposing key material to the admission handler.
func (r *KeyRuntime) CheckMPCConfigLease(tx storage.TxPorts, ref core.WalletRef, config identity.MessageDigest) error {
	return r.CheckRefreshKey(tx, ref, config, "")
}
func (r *KeyRuntime) CheckRefreshKey(tx storage.TxPorts, ref core.WalletRef, config identity.MessageDigest, id string) error {
	if err := r.checkCachedRootTx(tx); err != nil {
		return err
	}
	entry, err := r.cache.current(walletScope(ref))
	if err != nil {
		return err
	}
	if entry == nil || entry.mpc == nil || !entry.mpc.confirmed.Load() || entry.ctx.Err() != nil {
		return core.ErrWalletLocked
	}
	if entry.mpc.config != config {
		return core.ErrScopeMismatch
	}
	share := activeShare{r: r, ref: ref, ctx: tx.Context(), entry: entry, refreshID: id}
	// The root was verified above in this same read-only check.
	return share.check(tx, true)
}
func (s *activeShare) use(cipher crypto.EnvelopeCipher, fn func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
	var enc secret.EncryptedSecretEnvelope
	e := s.r.wallets.store.WithinTransaction(s.ctx, func(tx storage.TxPorts) error {
		if e := s.Check(tx); e != nil {
			return e
		}
		var e error
		enc, _, e = tx.Secrets().Get(tx.Context(), s.aad.Secret)
		return e
	})
	if e != nil {
		return e
	}
	handle, e := s.r.OpenMPCConfigKey(s.ctx, s.ref, s.material.Config)
	if e != nil {
		return e
	}
	defer handle.Destroy()
	blob, e := cipher.Decrypt(s.ctx, enc, s.aad, handle)
	if e != nil {
		return e
	}
	defer blob.Destroy()
	if e = fn(s.ctx, s.scope, s.material.Config, blob); e != nil {
		return e
	}
	return s.r.wallets.store.WithinTransaction(s.ctx, s.Check)
}

// Read an exact active, locally unlocked Config for one bounded operation.
func (r *KeyRuntime) WithActiveMPCConfig(ctx context.Context, ref core.WalletRef, id identity.MessageDigest, cipher crypto.EnvelopeCipher, fn func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
	if fn == nil || cipher == nil || r.identity == nil {
		return core.ErrInvalidArgument
	}
	return r.withRefreshSource(ctx, ref, id, cipher, "", fn)
}
func (r *KeyRuntime) withRefreshSource(ctx context.Context, ref core.WalletRef, id identity.MessageDigest, cipher crypto.EnvelopeCipher, fid string, fn func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
	s, e := r.openShare(ctx, ref, fid)
	if e != nil {
		return e
	}
	defer s.Close()
	if s.material.Config != id {
		return core.ErrScopeMismatch
	}
	return s.use(cipher, fn)
}

type mpcAddressSession struct {
	*activeShare
	a *mpcAddressRuntime
}

func (a *mpcAddressRuntime) BeginAddressDerivation(c context.Context, ref core.WalletRef, l secret.WalletUnlockLease) (address.Session, error) {
	if l != (secret.WalletUnlockLease{}) || a.r.identity == nil || a.cipher == nil || a.derive == nil {
		return nil, core.ErrScopeMismatch
	}
	s, e := a.r.openShare(c, ref, "")
	if e != nil {
		return nil, e
	}
	return &mpcAddressSession{s, a}, nil
}
func (s *mpcAddressSession) Source() address.Source {
	return address.Source{Root: wallet.RootKeyBinding{Ref: s.ref, KeyRef: s.scope.KeyRef}, RootIdentityHash: s.material.Public.RootIdentityHash(), BackendID: wallet.MPCBackendID, ConfigID: s.material.Config}
}
func (s *mpcAddressSession) DerivePublic(path wallet.DerivationPath) (wallet.DerivedPublicKey, error) {
	var out wallet.DerivedPublicKey
	e := s.use(s.a.cipher, func(c context.Context, scope mpc.ConfigScope, id identity.MessageDigest, blob secret.SecretBytes) error {
		pub, e := s.a.derive(c, scope, blob, id, s.a.prefix, path)
		if e != nil {
			return e
		}
		out = wallet.DerivedPublicKey{Root: s.Source().Root, Path: path, Curve: wallet.LocalHDCurve, PublicKey: pub}
		return nil
	})
	if e != nil {
		return wallet.DerivedPublicKey{}, e
	}
	return out, nil
}
