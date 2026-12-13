package keyruntime

import (
	"bytes"
	"context"
	"slices"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type walletDerivationAccess struct {
	runtime *KeyRuntime
	cipher  cryptoports.EnvelopeCipher
	opener  walletports.LocalHDRootOpener
}

type hdDerivationSnapshot struct {
	keys        walletKeySnapshot
	root        walletmodel.LocalHDRootRecord
	seed        secretmodel.EncryptedSecretEnvelope
	seedVersion domaincore.StateVersion
}

type hdDerivationGuard struct {
	access  *walletDerivationAccess
	ctx     context.Context
	borrow  walletKeyBorrow
	binding walletBorrowBinding
	request walletmodel.LocalHDDeriveRequest
	before  hdDerivationSnapshot
}

// Fixed to the supplied runtime's store/cache. The consumer never obtains a
// generic Seed getter, raw WDK, or caller-selectable secret/AAD reference.
func NewWalletDerivationRuntime(runtime *KeyRuntime, cipher cryptoports.EnvelopeCipher, opener walletports.LocalHDRootOpener) (wallet.DerivationRuntime, error) {
	if runtime == nil || runtime.wallets == nil || runtime.cache == nil || cipher == nil || opener == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &walletDerivationAccess{runtime: runtime, cipher: cipher, opener: opener}, nil
}

func (a *walletDerivationAccess) WithRoot(ctx context.Context, q walletmodel.LocalHDDeriveRequest, use func(walletmodel.RootKeyHandle) error) (err error) {
	defer func() { err = keyServiceError(err) }()
	if ctx == nil || q.Validate() != nil || use == nil {
		return domaincore.ErrInvalidArgument
	}
	r := a.runtime
	if err = r.checkScope(ctx, walletScope(q.Root.Ref)); err != nil {
		return err
	}
	work, err := r.cache.startWorkFor(ctx, walletScope(q.Root.Ref), true)
	if err != nil {
		return err
	}
	defer r.cache.finishWork(work)
	ctx, cancel := context.WithTimeout(work.ctx, keyHandleTimeout)
	defer cancel()
	b, err := r.wallets.access.borrow(ctx, q.Lease)
	if err != nil {
		return err
	}
	if b == nil {
		return domaincore.ErrWalletLocked
	}
	// This borrow stays owned here until ALL SDK private keys and temporary
	// plaintext drain. Lock must not finish just because AEAD decryption ended.
	defer b.release()
	bb := b.binding().clone()
	ctx, cancelLease := context.WithDeadline(ctx, bb.expiresAt)
	defer cancelLease()
	stop := context.AfterFunc(b.Context(), cancelLease)
	defer stop()
	if !slices.Contains(bb.purposes, secretmodel.PurposeSeed) {
		return domaincore.ErrInvalidLease
	}
	before, err := a.read(ctx, q)
	if err != nil {
		return err
	}
	g := &hdDerivationGuard{access: a, ctx: ctx, borrow: b, binding: bb, request: q, before: before}
	if err = g.Check(ctx); err != nil {
		return err
	}
	keyDone := make(chan struct{})
	key := newPurposeHandle(ctx, b.Context(), bb.expiresAt, bb.data, []secretmodel.SecretPurpose{secretmodel.PurposeSeed}, func(p secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
		if e := g.Check(ctx); e != nil {
			return e
		}
		return b.use(ctx, func(wdk secretmodel.SecretBytes) error {
			var e error
			*out, e = r.wallets.deriver.Derive(wdk, bb.data, p)
			if e == nil && out.Len() != secretmodel.DataKeyBytes {
				return domaincore.ErrKeyDerivation
			}
			return e
		})
	}, func() { close(keyDone) })
	defer func() { key.Destroy(); <-keyDone }()
	aad, err := before.root.AAD(before.keys.parent, secretmodel.SecretSeed)
	if err != nil {
		return err
	}
	seed, err := a.cipher.Decrypt(ctx, before.seed, aad, key)
	defer func() { seed.Destroy(); <-seed.Cleared() }()
	if err != nil {
		return err
	}
	if seed.Len() != walletmodel.BIP39SeedBytes {
		return domaincore.ErrSecretAuthentication
	}
	if err = g.Check(ctx); err != nil {
		return err
	}
	root, err := a.opener.OpenRoot(ctx, q.Root, before.root.Root, seed, g)
	if root != nil {
		defer func() { root.Destroy(); <-root.Cleared() }()
	}
	seed.Destroy()
	if err != nil {
		return err
	}
	if root == nil || root.RootBinding() != q.Root {
		return domaincore.ErrKeyDerivation
	}
	if err = g.Check(ctx); err != nil {
		return err
	}
	if err = use(root); err != nil {
		return err
	}
	return g.Check(ctx)
}

func (a *walletDerivationAccess) read(ctx context.Context, q walletmodel.LocalHDDeriveRequest) (v hdDerivationSnapshot, err error) {
	err = a.runtime.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		v, e = readHDDerivationSnapshotTx(tx.Context(), tx, q)
		return e
	})
	if err != nil {
		return hdDerivationSnapshot{}, err
	}
	return v, nil
}

func (g *hdDerivationGuard) Context() context.Context { return g.ctx }

func (g *hdDerivationGuard) Check(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := g.ctx.Err(); err != nil {
		return err
	}
	if g.borrow.Context().Err() != nil {
		return domaincore.ErrInvalidLease
	}
	r := g.access.runtime
	if err := r.checkRoot(ctx); err != nil {
		return err
	}
	current, err := g.access.read(ctx, g.request)
	if err != nil {
		return err
	}
	if err = r.wallets.checkBorrow(ctx, g.request.Lease, g.binding, g.borrow, current.keys); err != nil {
		return err
	}
	if !sameHDDerivationSnapshot(g.before, current) {
		return domaincore.ErrVersionConflict
	}
	if err = g.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func sameHDEnvelope(a, b secretmodel.EncryptedSecretEnvelope) bool {
	return a.EnvelopeVersion == b.EnvelopeVersion && a.CipherAlgorithm == b.CipherAlgorithm && a.DataKeyVersion == b.DataKeyVersion && a.Purpose == b.Purpose && a.AADHash == b.AADHash && bytes.Equal(a.Nonce, b.Nonce) && bytes.Equal(a.Ciphertext, b.Ciphertext)
}

func readHDDerivationSnapshotTx(ctx context.Context, tx storageports.TxPorts, q walletmodel.LocalHDDeriveRequest) (v hdDerivationSnapshot, err error) {
	var e error
	v.keys, e = readWalletKey(ctx, tx, q.Root.Ref, false)
	if e != nil {
		return hdDerivationSnapshot{}, e
	}
	if v.keys.wallet.Mode != domaincore.WalletLocalHD || v.keys.wallet.State == domaincore.WalletCreatePending || v.keys.wallet.ValidateKeyAccess() != nil || v.keys.parent.NodeRole != domaincore.RoleLocal {
		return hdDerivationSnapshot{}, domaincore.ErrInvalidTransition
	}
	v.root, e = tx.LocalHD().GetRoot(ctx, q.Root.Ref)
	if e != nil {
		return hdDerivationSnapshot{}, e
	}
	if v.root.Validate() != nil || v.root.Creation.Binding != q.Root || v.root.BackendID != q.BackendID || v.root.DataKeyVersion != v.keys.envelope.DataKeyVersion {
		return hdDerivationSnapshot{}, domaincore.ErrScopeMismatch
	}
	ref, e := v.root.Secret(secretmodel.SecretSeed)
	if e != nil {
		return hdDerivationSnapshot{}, e
	}
	v.seed, v.seedVersion, e = tx.Secrets().Get(ctx, ref)
	if e != nil {
		return hdDerivationSnapshot{}, e
	}
	if v.seedVersion == 0 || uint64(v.seedVersion) > domaincore.MaxVersion {
		return hdDerivationSnapshot{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func sameHDDerivationSnapshot(b, current hdDerivationSnapshot) bool {
	return current.keys.parent == b.keys.parent && current.keys.wallet == b.keys.wallet && current.keys.version == b.keys.version &&
		wrapperFingerprint(current.keys.envelope.WrappedWDK, current.keys.envelope.DataKeyVersion) == wrapperFingerprint(b.keys.envelope.WrappedWDK, b.keys.envelope.DataKeyVersion) &&
		current.root == b.root && current.seedVersion == b.seedVersion && sameHDEnvelope(current.seed, b.seed)
}
