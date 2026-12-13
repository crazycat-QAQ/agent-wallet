package wallet

import (
	"context"
	"crypto/subtle"
	"sync/atomic"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

// Explicit internal Owner capability, never a generic Seed getter or Agent API.
// The provider validates all required purposes and retains runtime ownership
// until the synchronous callback and ALL owned plaintext have drained.
type BackupRuntime interface {
	WithBackupMaterial(context.Context, walletmodel.LocalHDBackupRequest, func(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial) error) error
}

type LocalHDBackups struct {
	runtime  BackupRuntime
	creation CreationRuntime
	codec    walletports.SeedRecoveryPackageCodec
	mnemonic walletports.MnemonicCodec
	importer walletports.MnemonicMaterialImporter
	roots    walletports.LocalHDRootDeriver
}

var _ walletports.LocalHDBackupService = (*LocalHDBackups)(nil)

func NewLocalHDBackups(runtime BackupRuntime, creation CreationRuntime, codec walletports.SeedRecoveryPackageCodec, mnemonic walletports.MnemonicCodec, importer walletports.MnemonicMaterialImporter, roots walletports.LocalHDRootDeriver) (*LocalHDBackups, error) {
	if runtime == nil || creation == nil || codec == nil || mnemonic == nil || importer == nil || roots == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &LocalHDBackups{runtime, creation, codec, mnemonic, importer, roots}, nil
}

func backupError(err error) error {
	if err == nil {
		return nil
	}
	err = creationError(err)
	if err == domaincore.ErrStorageFailure {
		return domaincore.ErrRecoveryPackageInvalid
	}
	return err
}
func (s *LocalHDBackups) valid() bool {
	return s != nil && s.runtime != nil && s.creation != nil && s.codec != nil && s.mnemonic != nil && s.importer != nil && s.roots != nil
}

func (s *LocalHDBackups) Create(ctx context.Context, q walletmodel.LocalHDBackupRequest, recoveryKey secretmodel.SecretBytes) (result walletmodel.LocalHDRecoveryPackage, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrRecoveryPackageInvalid
		}
		err = backupError(err)
		if err != nil {
			result = walletmodel.LocalHDRecoveryPackage{}
		}
	}()
	if !s.valid() || ctx == nil || q.Validate() != nil || recoveryKey.Len() != walletmodel.RecoveryKeyBytes {
		return result, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var invoked, reentered, completed atomic.Bool
	err = s.runtime.WithBackupMaterial(ctx, q, func(c context.Context, identity walletmodel.LocalHDBackupIdentity, material walletmodel.ImportedMnemonicMaterial) error {
		if !invoked.CompareAndSwap(false, true) {
			reentered.Store(true)
			return domaincore.ErrRecoveryPackageInvalid
		}
		if identity.Binding != q.Root || identity.BackendID != q.BackendID {
			return domaincore.ErrScopeMismatch
		}
		if e := s.verifyMaterial(c, identity, material); e != nil {
			return e
		}
		var e error
		result, e = s.codec.Seal(c, identity, material, recoveryKey)
		if e != nil {
			return e
		}
		// Read back through the same public verification path, not just a
		// ciphertext hash or a successful AEAD call.
		_, e = s.Verify(c, result, identity, recoveryKey)
		if e == nil {
			completed.Store(true)
		}
		return e
	})
	if err != nil {
		return result, err
	}
	if !completed.Load() || reentered.Load() || result.Len() == 0 {
		return result, domaincore.ErrRecoveryPackageInvalid
	}
	return result, ctx.Err()
}

func (s *LocalHDBackups) Verify(ctx context.Context, pkg walletmodel.LocalHDRecoveryPackage, expected walletmodel.LocalHDBackupIdentity, recoveryKey secretmodel.SecretBytes) (metadata walletmodel.LocalHDBackupMetadata, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrRecoveryPackageInvalid
		}
		err = backupError(err)
		if err != nil {
			metadata = walletmodel.LocalHDBackupMetadata{}
		}
	}()
	if !s.valid() || ctx == nil || expected.Validate() != nil || recoveryKey.Len() != walletmodel.RecoveryKeyBytes {
		return metadata, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	material, err := s.codec.Open(ctx, pkg, expected, recoveryKey)
	defer drainMnemonicMaterial(material)
	if err != nil {
		return metadata, err
	}
	if err = s.verifyMaterial(ctx, expected, material); err != nil {
		return metadata, err
	}
	metadata, err = s.codec.Inspect(ctx, pkg)
	if err != nil {
		return metadata, err
	}
	if metadata.Validate() != nil || metadata.Identity != expected {
		return metadata, domaincore.ErrRecoveryPackageInvalid
	}
	return metadata, ctx.Err()
}

func sameBackupSecret(a, b secretmodel.SecretBytes) error {
	return a.Use(func(x []byte) error {
		return b.Use(func(y []byte) error {
			if len(x) != len(y) || subtle.ConstantTimeCompare(x, y) != 1 {
				return domaincore.ErrRecoveryPackageInvalid
			}
			return nil
		})
	})
}

// Rebuild entropy -> words -> Seed, compare Seed and normalized passphrase,
// then compare BOTH root public key and chain code with independent expectation.
func (s *LocalHDBackups) verifyMaterial(ctx context.Context, expected walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial) error {
	if expected.Validate() != nil || m.Encoding != expected.Encoding || m.Seed.Len() != 64 || (m.Passphrase != nil) != expected.HasPassphrase {
		return domaincore.ErrRecoveryPackageInvalid
	}
	words, err := s.mnemonic.EncodeEntropy(ctx, m.Entropy)
	defer func() { words.Destroy(); <-words.Cleared() }()
	if err != nil {
		return err
	}
	rebuilt, err := s.importer.Import(ctx, words, m.Passphrase)
	defer drainMnemonicMaterial(rebuilt)
	if err != nil {
		return err
	}
	if rebuilt.Encoding != expected.Encoding || (rebuilt.Passphrase != nil) != expected.HasPassphrase {
		return domaincore.ErrRecoveryPackageInvalid
	}
	if err = sameBackupSecret(m.Seed, rebuilt.Seed); err != nil {
		return err
	}
	if err = sameBackupSecret(m.Entropy, rebuilt.Entropy); err != nil {
		return err
	}
	if m.Passphrase != nil {
		if err = sameBackupSecret(*m.Passphrase, *rebuilt.Passphrase); err != nil {
			return err
		}
	}
	identity, err := s.roots.RootIdentity(ctx, rebuilt.Seed)
	if err != nil {
		return err
	}
	if identity != expected.Root {
		return domaincore.ErrRecoveryPackageInvalid
	}
	return ctx.Err()
}

func (s *LocalHDBackups) Restore(ctx context.Context, q walletmodel.LocalHDRestoreRequest, pkg walletmodel.LocalHDRecoveryPackage, recoveryKey secretmodel.SecretBytes) (result walletmodel.LocalHDRestoreCandidate, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrRecoveryPackageInvalid
		}
		err = backupError(err)
		if err != nil {
			result = walletmodel.LocalHDRestoreCandidate{}
		}
	}()
	if !s.valid() || ctx == nil || q.Validate() != nil || recoveryKey.Len() != walletmodel.RecoveryKeyBytes {
		return result, domaincore.ErrInvalidArgument
	}
	session, err := s.creation.BeginCreation(ctx, q.Target)
	if err != nil {
		return result, err
	}
	defer session.Close()
	ctx = session.Context()
	parent := session.Parent()
	if parent.Environment != q.Expected.Environment {
		return result, domaincore.ErrScopeMismatch
	}
	metadata, err := s.Verify(ctx, pkg, q.Expected, recoveryKey)
	if err != nil {
		return result, err
	}
	material, err := s.codec.Open(ctx, pkg, q.Expected, recoveryKey)
	defer drainMnemonicMaterial(material)
	if err != nil {
		return result, err
	}
	// A trusted but broken codec must not substitute material on its second
	// open. Validate the exact secrets that will actually be re-encrypted.
	if err = s.verifyMaterial(ctx, q.Expected, material); err != nil {
		return result, err
	}
	binding := q.Expected.Binding
	binding.Ref.InstanceID = parent.ID
	root := walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: binding, CreationID: q.Target.CreationID, Kind: walletmodel.LocalHDImport, CreatedAt: time.Now().UTC()}, BackendID: walletmodel.LocalHDBackendID, Root: q.Expected.Root, Encoding: q.Expected.Encoding, HasPassphrase: q.Expected.HasPassphrase, DataKeyVersion: 1}
	key, blobs, err := session.Encrypt(root, material)
	if err != nil {
		return result, err
	}
	if err = session.CheckActive(); err != nil {
		return result, err
	}
	err = s.creation.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := session.Check(tx); e != nil {
			return e
		}
		current, e := tx.Instances().Get(tx.Context(), parent.ID)
		if e != nil {
			return e
		}
		if current != parent {
			return domaincore.ErrVersionConflict
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	result = walletmodel.LocalHDRestoreCandidate{Source: metadata, PackageHash: pkg.Hash(), Parent: parent, Root: root, WalletKey: key}
	for _, blob := range blobs {
		result.Secrets = append(result.Secrets, walletmodel.LocalHDRecoverySecret{AAD: blob.AAD, Envelope: blob.Envelope.Clone()})
	}
	if err = result.Validate(); err != nil {
		return result, err
	}
	return result, ctx.Err()
}
