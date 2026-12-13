package wallet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type BackupReadinessRuntime interface {
	storageports.UnitOfWork
	BeginBackupReadiness(context.Context, walletmodel.LocalHDBackupReadyRequest) (BackupReadinessSession, error)
}

// Holds the real grant through the commit boundary. Check uses the SAME tx and
// rechecks all public/encrypted source versions and protected instance identity.
type BackupReadinessSession interface {
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
	Context() context.Context
	Candidate() walletmodel.LocalHDCandidate
	Operation() storagemodel.OperationRecord
	Identity() walletmodel.LocalHDBackupIdentity
	SourceHash() [32]byte
	Check(storageports.TxPorts) error
	Close()
}

type LocalHDBackupReadiness struct {
	runtime BackupReadinessRuntime
	backups *LocalHDBackups
	now     func() time.Time
}

var _ walletports.LocalHDBackupReadinessService = (*LocalHDBackupReadiness)(nil)

func NewLocalHDBackupReadiness(runtime BackupReadinessRuntime, backups *LocalHDBackups) (*LocalHDBackupReadiness, error) {
	if runtime == nil || !backups.valid() {
		return nil, domaincore.ErrInvalidArgument
	}
	return &LocalHDBackupReadiness{runtime, backups, time.Now}, nil
}

func (s *LocalHDBackupReadiness) Inspect(ctx context.Context, ref domaincore.WalletRef, id domaincore.OperationID) (result walletmodel.LocalHDBackupReadyResult, err error) {
	defer func() {
		err = creationError(err)
		if err != nil {
			result = walletmodel.LocalHDBackupReadyResult{}
		}
	}()
	if s == nil || s.runtime == nil || ctx == nil || ref.Validate() != nil || !id.Valid() {
		return result, domaincore.ErrInvalidArgument
	}
	err = s.runtime.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		result.Verification, e = tx.LocalHD().GetBackupVerification(tx.Context(), ref)
		if e != nil {
			return e
		}
		if result.Verification.VerificationID != id {
			return domaincore.ErrIdempotencyConflict
		}
		result.Wallet, e = tx.Wallets().Get(tx.Context(), ref)
		if e != nil {
			return e
		}
		result.Operation, e = tx.Operations().Get(tx.Context(), creationOperation(ref.InstanceID, result.Verification.Creation.CreationID))
		return e
	})
	return result, err
}

func (s *LocalHDBackupReadiness) MarkReady(ctx context.Context, q walletmodel.LocalHDBackupReadyRequest, pkg walletmodel.LocalHDRecoveryPackage, key secretmodel.SecretBytes) (result walletmodel.LocalHDBackupReadyResult, err error) {
	return s.markReady(ctx, q, pkg, key, nil)
}

type BackupReadinessObserver interface {
	CommitBackupReady(context.Context, storageports.TxPorts, walletmodel.LocalHDBackupReadyResult) error
}

func (s *LocalHDBackupReadiness) MarkReadyRecorded(ctx context.Context, q walletmodel.LocalHDBackupReadyRequest, pkg walletmodel.LocalHDRecoveryPackage, key secretmodel.SecretBytes, observer BackupReadinessObserver) (walletmodel.LocalHDBackupReadyResult, error) {
	if observer == nil {
		return walletmodel.LocalHDBackupReadyResult{}, domaincore.ErrInvalidArgument
	}
	return s.markReady(ctx, q, pkg, key, observer)
}
func (s *LocalHDBackupReadiness) markReady(ctx context.Context, q walletmodel.LocalHDBackupReadyRequest, pkg walletmodel.LocalHDRecoveryPackage, key secretmodel.SecretBytes, observer BackupReadinessObserver) (result walletmodel.LocalHDBackupReadyResult, err error) {
	commitStarted := false
	defer func() {
		if recover() != nil {
			if commitStarted {
				err = domaincore.ErrCommitUnknown
			} else {
				err = domaincore.ErrRecoveryPackageInvalid
			}
		}
		err = creationError(err)
		if err != nil {
			result = walletmodel.LocalHDBackupReadyResult{}
		}
	}()
	if s == nil || s.runtime == nil || !s.backups.valid() || s.now == nil || ctx == nil || q.Validate() != nil || pkg.Len() == 0 || key.Len() != walletmodel.RecoveryKeyBytes {
		return result, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// A committed checkpoint can be reconciled after restart/unlock expiry.
	// Replays still prove Recovery Key possession; they do not borrow live WDK.
	prior, e := s.Inspect(ctx, q.Backup.Root.Ref, q.VerificationID)
	if e == nil {
		v := prior.Verification
		if v.Creation.Binding != q.Backup.Root || v.Creation.CreationID != q.CreationID || v.PackageHash != pkg.Hash() {
			return result, domaincore.ErrIdempotencyConflict
		}
		m, e := s.backups.Verify(ctx, pkg, v.Backup.Identity, key)
		if e != nil {
			return result, e
		}
		if !sameBackupMetadata(m, v.Backup) {
			return result, domaincore.ErrIdempotencyConflict
		}
		// No state change, no new checkpoint/seed, no activation or risk release.
		return prior, nil
	}
	if !errors.Is(e, domaincore.ErrNotFound) {
		return result, e
	}
	session, e := s.runtime.BeginBackupReadiness(ctx, q)
	if e != nil {
		return result, e
	}
	defer session.Close()
	ctx = session.Context()
	candidate, operation := session.Candidate(), session.Operation()
	if candidate.Creation.Binding != q.Backup.Root || candidate.Creation.CreationID != q.CreationID || candidate.Root.Validate() != nil || candidate.Wallet.State != domaincore.WalletMaterialStaged || operation.State != domaincore.OperationRunning || operation.Kind != domaincore.OperationWalletCreate {
		return result, domaincore.ErrInvalidTransition
	}
	metadata, e := s.backups.verifyCurrentBackup(ctx, q.Backup, session.Identity(), pkg, key)
	if e != nil {
		return result, e
	}
	at := s.now().UTC()
	if at.Before(candidate.Wallet.UpdatedAt) {
		at = candidate.Wallet.UpdatedAt
	}
	if at.Before(operation.UpdatedAt) {
		at = operation.UpdatedAt
	}
	v := walletmodel.LocalHDBackupVerification{Creation: candidate.Creation, VerificationID: q.VerificationID, Backup: metadata, PackageHash: pkg.Hash(), SourceHash: session.SourceHash(), DataKeyVersion: candidate.Root.DataKeyVersion, SourceWalletVersion: candidate.Wallet.Version, ReadyWalletVersion: candidate.Wallet.Version + 1, SourceOperationVersion: operation.Version, ReadyOperationVersion: operation.Version + 1, VerifiedAt: at}
	if e = v.Validate(); e != nil {
		return result, e
	}
	w := candidate.Wallet
	w.State = domaincore.WalletBackupReady
	w.Version = v.ReadyWalletVersion
	w.UpdatedAt = at
	op := operation
	op.Version = v.ReadyOperationVersion
	op.UpdatedAt = at // Still RUNNING, activation is later.
	commitStarted = true
	err = s.runtime.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := session.Check(tx); e != nil {
			return e
		}
		if e := tx.LocalHD().CreateBackupVerification(tx.Context(), v); e != nil {
			return e
		}
		if e := tx.Wallets().CompareAndSet(tx.Context(), v.SourceWalletVersion, w); e != nil {
			return e
		}
		if e := tx.Operations().CompareAndSet(tx.Context(), v.SourceOperationVersion, op); e != nil {
			return e
		}
		if observer != nil {
			return observer.CommitBackupReady(tx.Context(), tx, walletmodel.LocalHDBackupReadyResult{Verification: v, Wallet: w, Operation: op})
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	// Known commit returns PUBLIC evidence even if a concurrent Lock cancels
	// the session immediately afterwards. Do not claim this committed write failed.
	return walletmodel.LocalHDBackupReadyResult{Verification: v, Wallet: w, Operation: op}, nil
}

func sameBackupMetadata(a, b walletmodel.LocalHDBackupMetadata) bool {
	a.CreatedAt = a.CreatedAt.UTC()
	b.CreatedAt = b.CreatedAt.UTC()
	return a == b
}

// Validate BOTH the offline package and the exact live encrypted material.
// The readiness session performs the final transactional snapshot/grant check.
func (s *LocalHDBackups) verifyCurrentBackup(ctx context.Context, q walletmodel.LocalHDBackupRequest, expected walletmodel.LocalHDBackupIdentity, pkg walletmodel.LocalHDRecoveryPackage, key secretmodel.SecretBytes) (metadata walletmodel.LocalHDBackupMetadata, err error) {
	metadata, err = s.Verify(ctx, pkg, expected, key)
	if err != nil {
		return metadata, err
	}
	var invoked, reentered, completed atomic.Bool
	err = s.runtime.WithBackupMaterial(ctx, q, func(c context.Context, i walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial) error {
		if !invoked.CompareAndSwap(false, true) {
			reentered.Store(true)
			return domaincore.ErrRecoveryPackageInvalid
		}
		if i != expected {
			return domaincore.ErrVersionConflict
		}
		e := s.verifyMaterial(c, i, m)
		if e == nil {
			completed.Store(true)
		}
		return e
	})
	if err == nil && (!completed.Load() || reentered.Load()) {
		err = domaincore.ErrRecoveryPackageInvalid
	}
	return metadata, err
}
