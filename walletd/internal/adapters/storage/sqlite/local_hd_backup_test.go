//go:build linux || darwin

package sqlite

import (
	"context"
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func backupRecordFixture(root walletmodel.LocalHDRootRecord) walletmodel.LocalHDBackupVerification {
	return walletmodel.LocalHDBackupVerification{Creation: root.Creation, VerificationID: "verify-" + root.Creation.CreationID, Backup: walletmodel.LocalHDBackupMetadata{Version: 1, Identity: backupIdentity(root, "test"), PackageID: "backup-package", CreatedAt: root.Creation.CreatedAt}, PackageHash: [32]byte{1}, SourceHash: [32]byte{2}, DataKeyVersion: 1, SourceWalletVersion: 2, ReadyWalletVersion: 3, SourceOperationVersion: 2, ReadyOperationVersion: 3, VerifiedAt: root.Creation.CreatedAt.Add(time.Second)}
}
func commitBackupFixture(tx storageports.TxPorts, v walletmodel.LocalHDBackupVerification) error {
	ctx := tx.Context()
	if e := tx.LocalHD().CreateBackupVerification(ctx, v); e != nil {
		return e
	}
	w, e := tx.Wallets().Get(ctx, v.Creation.Binding.Ref)
	if e != nil {
		return e
	}
	w.State = domaincore.WalletBackupReady
	w.Version = v.ReadyWalletVersion
	w.UpdatedAt = v.VerifiedAt
	if e = tx.Wallets().CompareAndSet(ctx, v.SourceWalletVersion, w); e != nil {
		return e
	}
	op, e := tx.Operations().Get(ctx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: v.Creation.Binding.Ref.InstanceID}, OperationID: v.Creation.CreationID})
	if e != nil {
		return e
	}
	op.Version = v.ReadyOperationVersion
	op.UpdatedAt = v.VerifiedAt
	return tx.Operations().CompareAndSet(ctx, v.SourceOperationVersion, op)
}

func TestLocalHDBackupVerificationRepositoryAtomicImmutableAndScoped(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	initializeRepo(t, s, domaincore.RoleLocal)
	root := hdRootFixture("backup")
	stageHDRootParents(t, s, root)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return tx.LocalHD().CreateRoot(tx.Context(), root) }), nil)
	v := backupRecordFixture(root)
	// Callback failure rolls checkpoint and both CAS updates back together.
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := commitBackupFixture(tx, v); e != nil {
			return e
		}
		return domaincore.ErrStorageFailure
	}), domaincore.ErrStorageFailure)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, e := tx.LocalHD().GetBackupVerification(tx.Context(), root.Creation.Binding.Ref)
		return e
	}), domaincore.ErrNotFound)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return commitBackupFixture(tx, v) }), nil)
	var escaped storageports.LocalHDRepository
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		escaped = tx.LocalHD()
		got, e := escaped.GetBackupVerification(tx.Context(), root.Creation.Binding.Ref)
		if e != nil {
			return e
		}
		if got != v {
			t.Fatal("backup checkpoint changed")
		}
		_, e = escaped.GetBackupVerification(tx.Context(), domaincore.WalletRef{InstanceID: "foreign", WalletID: "backup"})
		checkError(t, e, domaincore.ErrScopeMismatch)
		return nil
	}), nil)
	got, e := escaped.GetBackupVerification(ctx, root.Creation.Binding.Ref)
	checkError(t, e, domaincore.ErrTransactionClosed)
	if got != (walletmodel.LocalHDBackupVerification{}) {
		t.Fatal("closed repository returned checkpoint")
	}
	checkError(t, s.Close(ctx), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		got, e := tx.LocalHD().GetBackupVerification(tx.Context(), root.Creation.Binding.Ref)
		if e == nil && got != v {
			t.Fatal("checkpoint lost on restart")
		}
		return e
	}), nil)
	// Direct disk corruption is detected as inconsistent public evidence.
	_, e = s.db.Exec("UPDATE local_hd_backup_verifications SET identity_hash=?", make([]byte, 32))
	requireConstraint(t, e)
	_, e = s.db.Exec("UPDATE local_hd_backup_verifications SET identity_hash=?", append([]byte{7}, make([]byte, 31)...))
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		got, e := tx.LocalHD().GetBackupVerification(tx.Context(), root.Creation.Binding.Ref)
		if got != (walletmodel.LocalHDBackupVerification{}) {
			t.Fatal("corrupt proof leaked")
		}
		return e
	}), domaincore.ErrStorageFailure)
}

func TestLocalHDBackupCheckpointReopenDoesNotInventVerification(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initializeRepo(t, initialStore, domaincore.RoleLocal)
	root := hdRootFixture("reopen-backup")
	stageHDRootParents(t, initialStore, root)
	checkError(t, initialStore.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return tx.LocalHD().CreateRoot(tx.Context(), root) }), nil)
	s := reopenBaselineStore(t, initialStore, opts)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM local_hd_backup_verifications").Scan(&count), nil)
	if count != 0 {
		t.Fatal("reopen invented verification")
	}
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, e := tx.LocalHD().GetBackupVerification(tx.Context(), root.Creation.Binding.Ref)
		return e
	}), domaincore.ErrNotFound)
	checkError(t, s.Migrate(ctx), nil)
}
