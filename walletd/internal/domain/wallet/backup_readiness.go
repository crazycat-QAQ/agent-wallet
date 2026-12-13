package wallet

import (
	"crypto/sha256"
	"encoding/binary"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

// A public identity commitment, not a hash of Seed/password/Recovery Key.
func (i LocalHDBackupIdentity) Hash() ([32]byte, error) {
	if err := i.Validate(); err != nil {
		return [32]byte{}, err
	}
	b := []byte("walletd/local-hd/backup-identity/v1\x00")
	for _, v := range []string{string(i.Binding.Ref.InstanceID), string(i.Binding.Ref.WalletID), i.Binding.KeyRef, i.Environment, i.BackendID, i.Root.Curve, i.Encoding.Wordlist, BIP39NormalizationProfile} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	b = binary.BigEndian.AppendUint32(b, i.Encoding.Version)
	b = append(b, i.Root.PublicKey[:]...)
	b = append(b, i.Root.ChainCode[:]...)
	if i.HasPassphrase {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return sha256.Sum256(b), nil
}

// Internal request, never a wire DTO or proof of verification. The service
// derives the expected identity and versions from its own runtime/store.
type LocalHDBackupReadyRequest struct {
	Backup         LocalHDBackupRequest
	CreationID     domaincore.OperationID
	VerificationID domaincore.OperationID
}

func (q LocalHDBackupReadyRequest) Validate() error {
	if q.Backup.Validate() != nil || !q.CreationID.Valid() || !q.VerificationID.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable public checkpoint; shape validation alone is not crypto authority.
// Created only in the same transaction as Wallet BACKUP_READY + operation CAS.
type LocalHDBackupVerification struct {
	Creation               LocalHDCreation
	VerificationID         domaincore.OperationID
	Backup                 LocalHDBackupMetadata
	PackageHash            [32]byte
	SourceHash             [32]byte // Encrypted envelopes, versions and public metadata only.
	DataKeyVersion         secretmodel.DataKeyVersion
	SourceWalletVersion    domaincore.StateVersion
	ReadyWalletVersion     domaincore.StateVersion
	SourceOperationVersion domaincore.StateVersion
	ReadyOperationVersion  domaincore.StateVersion
	VerifiedAt             time.Time
}

func (v LocalHDBackupVerification) Validate() error {
	validPair := func(a, b domaincore.StateVersion) bool { return a > 0 && uint64(a) < domaincore.MaxVersion && b == a+1 }
	if v.Creation.Validate() != nil || !v.VerificationID.Valid() || v.Backup.Validate() != nil || v.Backup.Identity.Binding != v.Creation.Binding ||
		v.PackageHash == [32]byte{} || v.SourceHash == [32]byte{} || !v.DataKeyVersion.Valid() ||
		!validPair(v.SourceWalletVersion, v.ReadyWalletVersion) || !validPair(v.SourceOperationVersion, v.ReadyOperationVersion) ||
		!domaincore.ValidTime(v.VerifiedAt) || v.VerifiedAt.Before(v.Creation.CreatedAt) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Current public state plus historical checkpoint. READY is not ACTIVE/unlocked.
type LocalHDBackupReadyResult struct {
	Verification LocalHDBackupVerification
	Wallet       storagemodel.WalletMetadata
	Operation    storagemodel.OperationRecord
}
