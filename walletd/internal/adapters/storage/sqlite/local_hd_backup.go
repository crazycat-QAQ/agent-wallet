//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func backupIdentity(root walletmodel.LocalHDRootRecord, environment string) walletmodel.LocalHDBackupIdentity {
	return walletmodel.LocalHDBackupIdentity{Binding: root.Creation.Binding, Environment: environment, BackendID: root.BackendID, Root: root.Root, Encoding: root.Encoding, HasPassphrase: root.HasPassphrase}
}

func (r *localHDRepository) CreateBackupVerification(ctx context.Context, v walletmodel.LocalHDBackupVerification) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		ref := v.Creation.Binding.Ref
		parent, err := requireInstance(ctx, tx, ref.InstanceID)
		if err != nil {
			return err
		}
		root, err := readHDRoot(ctx, tx, ref)
		if err != nil {
			return err
		}
		w, err := readWallet(ctx, tx, ref, parent)
		if err != nil {
			return err
		}
		op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: ref.InstanceID}, OperationID: v.Creation.CreationID})
		if err != nil {
			return err
		}
		if parent.NodeRole != domaincore.RoleLocal || parent.State != domaincore.InstanceInitialized || w.State != domaincore.WalletMaterialStaged || w.Version != v.SourceWalletVersion ||
			root.Creation != v.Creation || root.DataKeyVersion != v.DataKeyVersion || v.Backup.Identity != backupIdentity(root, parent.Environment) ||
			op.Kind != domaincore.OperationWalletCreate || op.State != domaincore.OperationRunning || op.Version != v.SourceOperationVersion || v.VerifiedAt.Before(w.UpdatedAt) || v.VerifiedAt.Before(op.UpdatedAt) {
			return domaincore.ErrVersionConflict
		}
		identityHash, err := v.Backup.Identity.Hash()
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.local_hd_backup_verifications(instance_id,wallet_id,creation_id,key_ref,verification_id,package_id,package_version,package_created_at,package_hash,identity_hash,source_hash,data_key_version,source_wallet_version,ready_wallet_version,source_operation_version,ready_operation_version,verified_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			ref.InstanceID, ref.WalletID, v.Creation.CreationID, v.Creation.Binding.KeyRef, v.VerificationID, v.Backup.PackageID, int64(v.Backup.Version), v.Backup.CreatedAt.UTC().Format(businessTimeLayout), v.PackageHash[:], identityHash[:], v.SourceHash[:], int64(v.DataKeyVersion), int64(v.SourceWalletVersion), int64(v.ReadyWalletVersion), int64(v.SourceOperationVersion), int64(v.ReadyOperationVersion), v.VerifiedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *localHDRepository) GetBackupVerification(ctx context.Context, ref domaincore.WalletRef) (result walletmodel.LocalHDBackupVerification, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return domaincore.ErrInvalidArgument
		}
		parent, e := requireInstance(ctx, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		var creation domaincore.OperationID
		var keyRef, packageTime, verifiedTime string
		var version, dk, wv, rv, ov, ro int64
		var packageHash, identityHash, sourceHash []byte
		e = tx.QueryRowContext(ctx, "SELECT creation_id,key_ref,verification_id,package_id,package_version,package_created_at,package_hash,identity_hash,source_hash,data_key_version,source_wallet_version,ready_wallet_version,source_operation_version,ready_operation_version,verified_at FROM main.local_hd_backup_verifications WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).
			Scan(&creation, &keyRef, &result.VerificationID, &result.Backup.PackageID, &version, &packageTime, &packageHash, &identityHash, &sourceHash, &dk, &wv, &rv, &ov, &ro, &verifiedTime)
		if e != nil {
			return rowError(e)
		}
		if version != 1 || dk <= 0 || wv <= 0 || rv <= 0 || ov <= 0 || ro <= 0 || len(packageHash) != 32 || len(identityHash) != 32 || len(sourceHash) != 32 {
			return domaincore.ErrStorageFailure
		}
		root, e := readHDRoot(ctx, tx, ref)
		if e != nil {
			return domaincore.ErrStorageFailure
		}
		w, e := readWallet(ctx, tx, ref, parent)
		if e != nil {
			return domaincore.ErrStorageFailure
		}
		op, e := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: ref.InstanceID}, OperationID: creation})
		if e != nil {
			return domaincore.ErrStorageFailure
		}
		result.Creation = root.Creation
		result.Backup.Version = uint32(version)
		result.Backup.Identity = backupIdentity(root, parent.Environment)
		result.Backup.CreatedAt, e = storedTime(packageTime)
		if e != nil {
			return e
		}
		result.VerifiedAt, e = storedTime(verifiedTime)
		if e != nil {
			return e
		}
		copy(result.PackageHash[:], packageHash)
		copy(result.SourceHash[:], sourceHash)
		result.DataKeyVersion = root.DataKeyVersion
		result.SourceWalletVersion = domaincore.StateVersion(wv)
		result.ReadyWalletVersion = domaincore.StateVersion(rv)
		result.SourceOperationVersion = domaincore.StateVersion(ov)
		result.ReadyOperationVersion = domaincore.StateVersion(ro)
		h, e := result.Backup.Identity.Hash()
		if e != nil || string(h[:]) != string(identityHash) || result.Validate() != nil || root.Creation.CreationID != creation || root.Creation.Binding.KeyRef != keyRef || int64(root.DataKeyVersion) != dk ||
			parent.NodeRole != domaincore.RoleLocal || parent.State != domaincore.InstanceInitialized || w.Version < result.ReadyWalletVersion || w.State == domaincore.WalletCreatePending || w.State == domaincore.WalletMaterialStaged || op.Version < result.ReadyOperationVersion {
			return domaincore.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		return walletmodel.LocalHDBackupVerification{}, err
	}
	return result, nil
}
