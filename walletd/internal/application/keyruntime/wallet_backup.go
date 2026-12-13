package keyruntime

import (
	"context"
	"slices"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type walletBackupAccess struct {
	runtime *KeyRuntime
	cipher  cryptoports.EnvelopeCipher
}
type backupSnapshot struct {
	keys     walletKeySnapshot
	root     walletmodel.LocalHDRootRecord
	blobs    [3]secretmodel.EncryptedSecretEnvelope
	versions [3]domaincore.StateVersion
}

func NewWalletBackupRuntime(runtime *KeyRuntime, cipher cryptoports.EnvelopeCipher) (wallet.BackupRuntime, error) {
	if runtime == nil || runtime.wallets == nil || runtime.cache == nil || cipher == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &walletBackupAccess{runtime, cipher}, nil
}
func backupSecretTypes(hasPhrase bool) []secretmodel.SecretType {
	types := []secretmodel.SecretType{secretmodel.SecretSeed, secretmodel.SecretMnemonic}
	if hasPhrase {
		types = append(types, secretmodel.SecretBIP39Passphrase)
	}
	return types
}

func (a *walletBackupAccess) read(ctx context.Context, q walletmodel.LocalHDBackupRequest) (v backupSnapshot, err error) {
	err = a.runtime.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		v, e = readBackupSnapshotTx(tx.Context(), tx, q)
		return e
	})
	if err != nil {
		return backupSnapshot{}, err
	}
	return v, nil
}

func readBackupSnapshotTx(ctx context.Context, tx storageports.TxPorts, q walletmodel.LocalHDBackupRequest) (v backupSnapshot, err error) {
	var e error
	v.keys, e = readWalletKey(ctx, tx, q.Root.Ref, false)
	if e != nil {
		return v, e
	}
	if v.keys.wallet.Mode != domaincore.WalletLocalHD || v.keys.wallet.State == domaincore.WalletCreatePending || v.keys.wallet.ValidateKeyAccess() != nil || v.keys.parent.NodeRole != domaincore.RoleLocal {
		return v, domaincore.ErrInvalidTransition
	}
	v.root, e = tx.LocalHD().GetRoot(ctx, q.Root.Ref)
	if e != nil {
		return v, e
	}
	if v.root.Validate() != nil || v.root.Creation.Binding != q.Root || v.root.BackendID != q.BackendID || v.root.DataKeyVersion != v.keys.envelope.DataKeyVersion {
		return v, domaincore.ErrScopeMismatch
	}
	for index, typ := range backupSecretTypes(v.root.HasPassphrase) {
		ref, e := v.root.Secret(typ)
		if e != nil {
			return v, e
		}
		v.blobs[index], v.versions[index], e = tx.Secrets().Get(ctx, ref)
		if e != nil {
			return v, e
		}
		if v.versions[index] == 0 || uint64(v.versions[index]) > domaincore.MaxVersion {
			return v, domaincore.ErrStorageFailure
		}
	}
	return v, nil
}

func sameBackupSnapshot(a, b backupSnapshot) bool {
	if a.keys.parent != b.keys.parent || a.keys.wallet != b.keys.wallet || a.keys.version != b.keys.version ||
		wrapperFingerprint(a.keys.envelope.WrappedWDK, a.keys.envelope.DataKeyVersion) != wrapperFingerprint(b.keys.envelope.WrappedWDK, b.keys.envelope.DataKeyVersion) || a.root != b.root || a.versions != b.versions {
		return false
	}
	for i := range a.blobs {
		if !sameHDEnvelope(a.blobs[i], b.blobs[i]) {
			return false
		}
	}
	return true
}

func drainBackupMaterial(m walletmodel.ImportedMnemonicMaterial) {
	m.Destroy()
	<-m.Seed.Cleared()
	<-m.Entropy.Cleared()
	<-m.Mnemonic.Cleared()
	if m.Passphrase != nil {
		<-m.Passphrase.Cleared()
	}
}

func (a *walletBackupAccess) WithBackupMaterial(ctx context.Context, q walletmodel.LocalHDBackupRequest, use func(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial) error) (err error) {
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
	borrow, err := r.wallets.access.borrow(ctx, q.Lease)
	if err != nil {
		return err
	}
	if borrow == nil {
		return domaincore.ErrWalletLocked
	}
	defer borrow.release()
	bb := borrow.binding().clone()
	ctx, cancelLease := context.WithDeadline(ctx, bb.expiresAt)
	defer cancelLease()
	stop := context.AfterFunc(borrow.Context(), cancelLease)
	defer stop()
	before, err := a.read(ctx, q)
	if err != nil {
		return err
	}
	types := backupSecretTypes(before.root.HasPassphrase)
	purposes := make([]secretmodel.SecretPurpose, 0, len(types))
	for _, typ := range types {
		if !slices.Contains(bb.purposes, typ.Purpose()) {
			return domaincore.ErrInvalidLease
		}
		purposes = append(purposes, typ.Purpose())
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := r.checkRoot(ctx); e != nil {
			return e
		}
		current, e := a.read(ctx, q)
		if e != nil {
			return e
		}
		if e = r.wallets.checkBorrow(ctx, q.Lease, bb, borrow, current.keys); e != nil {
			return e
		}
		if !sameBackupSnapshot(before, current) {
			return domaincore.ErrVersionConflict
		}
		return ctx.Err()
	}
	if err = check(); err != nil {
		return err
	}
	keyDone := make(chan struct{})
	handle := newPurposeHandle(ctx, borrow.Context(), bb.expiresAt, bb.data, purposes, func(p secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
		if e := check(); e != nil {
			return e
		}
		return borrow.use(ctx, func(wdk secretmodel.SecretBytes) error {
			var e error
			*out, e = r.wallets.deriver.Derive(wdk, bb.data, p)
			if e == nil && out.Len() != secretmodel.DataKeyBytes {
				return domaincore.ErrKeyDerivation
			}
			return e
		})
	}, func() { close(keyDone) })
	defer func() { handle.Destroy(); <-keyDone }()
	var material walletmodel.ImportedMnemonicMaterial
	defer func() { drainBackupMaterial(material) }()
	material.Encoding = before.root.Encoding
	for index, typ := range types {
		aad, e := before.root.AAD(before.keys.parent, typ)
		if e != nil {
			return e
		}
		plain, e := a.cipher.Decrypt(ctx, before.blobs[index], aad, handle)
		if e != nil {
			plain.Destroy()
			<-plain.Cleared()
			return e
		}
		switch typ {
		case secretmodel.SecretSeed:
			material.Seed = plain
		case secretmodel.SecretMnemonic:
			encoding, entropy, e := walletmodel.DecodeLocalHDMnemonicSecret(plain)
			plain.Destroy()
			<-plain.Cleared()
			material.Entropy = entropy
			if e != nil || encoding != material.Encoding {
				return domaincore.ErrRecoveryPackageInvalid
			}
		case secretmodel.SecretBIP39Passphrase:
			material.Passphrase = &plain
		}
	}
	if material.Seed.Len() != 64 || material.Passphrase != nil && (material.Passphrase.Len() == 0 || material.Passphrase.Len() > walletmodel.MaxBIP39PassphraseBytes) {
		return domaincore.ErrRecoveryPackageInvalid
	}
	if err = check(); err != nil {
		return err
	}
	identity := walletmodel.LocalHDBackupIdentity{Binding: q.Root, Environment: before.keys.parent.Environment, BackendID: before.root.BackendID, Root: before.root.Root, Encoding: before.root.Encoding, HasPassphrase: before.root.HasPassphrase}
	if err = use(ctx, identity, material); err != nil {
		return err
	}
	return check()
}
