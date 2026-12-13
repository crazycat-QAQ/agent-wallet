package wallet

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

const MaxLocalHDRecoveryPackageBytes = 16 << 10
const LocalHDRecoveryVersion uint32 = 1
const RecoveryKeyBytes = 32

// Independently expected ownership, not a claim trusted merely because a file
// contains it. Keys restore to the original Wallet/KeyRef, never a new ledger.
type LocalHDBackupIdentity struct {
	Binding       RootKeyBinding
	Environment   string
	BackendID     string
	Root          LocalHDRootIdentity
	Encoding      MnemonicFormat
	HasPassphrase bool
}

func (i LocalHDBackupIdentity) Validate() error {
	if i.Binding.Validate() != nil || !domaincore.ValidToken(i.Environment, domaincore.MaxEnvironmentBytes) || i.BackendID != LocalHDBackendID || i.Root.Validate() != nil || i.Encoding.Validate() != nil {
		return domaincore.ErrRecoveryPackageInvalid
	}
	return nil
}

type LocalHDBackupMetadata struct {
	Version   uint32
	Identity  LocalHDBackupIdentity
	PackageID string
	CreatedAt time.Time
}

func (m LocalHDBackupMetadata) Validate() error {
	if m.Version != LocalHDRecoveryVersion || m.Identity.Validate() != nil || !domaincore.ValidToken(m.PackageID, domaincore.MaxIdentifierBytes) || !domaincore.ValidTime(m.CreatedAt) {
		return domaincore.ErrRecoveryPackageInvalid
	}
	return nil
}

// Owned ciphertext only. Constructor/Inspect/Hash do not authenticate a backup;
// Verify must decrypt and rebuild Seed and full root identity independently.
type LocalHDRecoveryPackage struct{ encoded []byte }

func NewLocalHDRecoveryPackage(raw []byte) (LocalHDRecoveryPackage, error) {
	if len(raw) == 0 || len(raw) > MaxLocalHDRecoveryPackageBytes {
		return LocalHDRecoveryPackage{}, domaincore.ErrRecoveryPackageInvalid
	}
	return LocalHDRecoveryPackage{encoded: bytes.Clone(raw)}, nil
}
func (p LocalHDRecoveryPackage) Bytes() []byte  { return bytes.Clone(p.encoded) }
func (p LocalHDRecoveryPackage) Len() int       { return len(p.encoded) }
func (p LocalHDRecoveryPackage) Hash() [32]byte { return sha256.Sum256(p.encoded) }
func (LocalHDRecoveryPackage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[ENCRYPTED RECOVERY PACKAGE]"))
}
func (LocalHDRecoveryPackage) LogValue() slog.Value {
	return slog.StringValue("[ENCRYPTED RECOVERY PACKAGE]")
}

type LocalHDBackupRequest struct {
	Root      RootKeyBinding
	BackendID string
	Lease     secretmodel.WalletUnlockLease
}

func (q LocalHDBackupRequest) Validate() error {
	if q.Root.Validate() != nil || q.BackendID != LocalHDBackendID || q.Lease.Validate() != nil || q.Lease.Ref != q.Root.Ref {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type LocalHDRestoreRequest struct {
	Target   LocalHDCandidateRequest // Initialized target instance, real lease, NEW wallet password.
	Expected LocalHDBackupIdentity
}

func (q LocalHDRestoreRequest) Validate() error {
	if q.Target.Validate() != nil || q.Expected.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type LocalHDRecoverySecret struct {
	AAD      secretmodel.SecretAAD
	Envelope secretmodel.EncryptedSecretEnvelope
}

// Ciphertext preparation only, NOT a persisted Wallet or activation grant.
// No ledger is created, no Active Secret overwritten. Future recovery workflow
// must validate current ownership/uniqueness and missing authority state first.
type LocalHDRestoreCandidate struct {
	Source      LocalHDBackupMetadata
	PackageHash [32]byte
	Parent      storagemodel.InstanceMetadata
	Root        LocalHDRootRecord
	WalletKey   secretmodel.WalletKeyEnvelope
	Secrets     []LocalHDRecoverySecret
}

func (c LocalHDRestoreCandidate) Validate() error {
	if c.Source.Validate() != nil || c.PackageHash == [32]byte{} || c.Parent.Validate() != nil || c.Parent.State != domaincore.InstanceInitialized || c.Parent.NodeRole != domaincore.RoleLocal ||
		c.Parent.Environment != c.Source.Identity.Environment || c.Root.Validate() != nil || c.Root.Creation.Binding.Ref.InstanceID != c.Parent.ID ||
		c.Root.Creation.Binding.Ref.WalletID != c.Source.Identity.Binding.Ref.WalletID || c.Root.Creation.Binding.KeyRef != c.Source.Identity.Binding.KeyRef ||
		c.Root.Root != c.Source.Identity.Root || c.Root.Encoding != c.Source.Identity.Encoding || c.Root.HasPassphrase != c.Source.Identity.HasPassphrase || c.Root.DataKeyVersion != 1 ||
		c.WalletKey.ValidateContext(c.Parent) != nil || c.WalletKey.Ref != c.Root.Creation.Binding.Ref || c.WalletKey.DataKeyVersion != c.Root.DataKeyVersion {
		return domaincore.ErrRecoveryPackageInvalid
	}
	types := []secretmodel.SecretType{secretmodel.SecretSeed, secretmodel.SecretMnemonic}
	if c.Root.HasPassphrase {
		types = append(types, secretmodel.SecretBIP39Passphrase)
	}
	if len(c.Secrets) != len(types) {
		return domaincore.ErrRecoveryPackageInvalid
	}
	for index, typ := range types {
		aad, e := c.Root.AAD(c.Parent, typ)
		if e != nil || c.Secrets[index].AAD != aad {
			return domaincore.ErrRecoveryPackageInvalid
		}
		encoded, e := secretmodel.BuildWalletSecretAAD(aad)
		if e != nil {
			return domaincore.ErrRecoveryPackageInvalid
		}
		hash, e := encoded.Hash()
		blob := c.Secrets[index].Envelope
		if e != nil || blob.Validate() != nil || blob.AADHash != hash || blob.DataKeyVersion != aad.DataKeyVersion || blob.Purpose != typ.Purpose() {
			return domaincore.ErrRecoveryPackageInvalid
		}
	}
	return nil
}
