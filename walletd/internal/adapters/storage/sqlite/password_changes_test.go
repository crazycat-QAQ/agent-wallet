//go:build linux || darwin

package sqlite

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func receiptFixture() secretmodel.PasswordChangeRecord {
	return secretmodel.PasswordChangeRecord{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: "instance-1", WalletID: "wallet-1"}, OperationID: "change-1", PreviousVersion: 1, CredentialVersion: 2, DataKeyVersion: 1, WrapperHash: [32]byte{1}, CreatedAt: repoVersion().CreatedAt}
}

func TestPasswordReceiptAtomicWithWrapperAndReopen(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	record := receiptFixture()
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
	update := func(p storageports.TxPorts) error {
		_, w, _, _ := secretFixtures(t)
		v := domaincore.StateVersion(1)
		if _, err := p.WalletKeys().Put(p.Context(), w.Ref, &v, w); err != nil {
			return err
		}
		return p.PasswordChanges().Create(p.Context(), record)
	}
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := update(p); err != nil {
			return err
		}
		return domaincore.ErrInvalidTransition
	}), domaincore.ErrInvalidTransition)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, _, err := p.WalletKeys().Get(p.Context(), domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"})
		checkError(t, err, nil)
		got, err := p.PasswordChanges().Get(p.Context(), record.Scope, record.OperationID)
		checkError(t, err, domaincore.ErrNotFound)
		if got != (secretmodel.PasswordChangeRecord{}) {
			t.Fatal("partial missing receipt")
		}
		return update(p)
	}), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	var escaped storageports.PasswordChangeRepository
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		escaped = p.PasswordChanges()
		got, err := escaped.Get(p.Context(), record.Scope, record.OperationID)
		checkError(t, err, nil)
		if got != record {
			t.Fatal("receipt roundtrip mismatch")
		}
		checkError(t, escaped.Create(p.Context(), record), domaincore.ErrAlreadyExists)
		other := record.Scope
		other.WalletID = "wallet-2"
		_, err = escaped.Get(p.Context(), other, record.OperationID)
		checkError(t, err, domaincore.ErrNotFound)
		other.InstanceID = "other"
		_, err = escaped.Get(p.Context(), other, record.OperationID)
		checkError(t, err, domaincore.ErrScopeMismatch)
		return nil
	}), nil)
	got, err := escaped.Get(context.Background(), record.Scope, record.OperationID)
	checkError(t, err, domaincore.ErrTransactionClosed)
	if got != (secretmodel.PasswordChangeRecord{}) {
		t.Fatal("escaped data")
	}
}

func TestPasswordReceiptRejectsCorruptionAndSQLConstraints(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	record := receiptFixture()
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.PasswordChanges().Create(p.Context(), record) }), nil)
	for _, q := range []string{"UPDATE password_change_receipts SET previous_version=0", "UPDATE password_change_receipts SET credential_version=4", "UPDATE password_change_receipts SET wrapper_hash=zeroblob(32)", "UPDATE password_change_receipts SET wallet_id='missing'", "UPDATE password_change_receipts SET secret_scope='instance'"} {
		_, err := s.db.Exec(q)
		requireConstraint(t, err)
	}
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		tx := p.(*transactionPorts).scope.tx
		_, err := tx.Exec("PRAGMA ignore_check_constraints=ON")
		checkError(t, err, nil)
		defer tx.Exec("PRAGMA ignore_check_constraints=OFF")
		_, err = tx.Exec("UPDATE password_change_receipts SET wrapper_hash=zeroblob(32)")
		checkError(t, err, nil)
		got, err := p.PasswordChanges().Get(p.Context(), record.Scope, record.OperationID)
		checkError(t, err, domaincore.ErrStorageFailure)
		if got != (secretmodel.PasswordChangeRecord{}) {
			t.Fatal("partial corrupt receipt")
		}
		return nil
	})
	checkError(t, err, domaincore.ErrStorageFailure)
}

func TestPasswordReceiptAfterKeyStoreReopen(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	seedSecretParents(t, initialStore)
	checkError(t, initialStore.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
	s := reopenBaselineStore(t, initialStore, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, v, err := p.InstanceKeys().Get(p.Context(), "instance-1")
		wantVersion(t, v, err, 1, nil)
		return p.PasswordChanges().Create(p.Context(), receiptFixture())
	}), nil)
	var head int
	checkError(t, s.db.QueryRow("PRAGMA user_version").Scan(&head), nil)
	if head != expectedSchemaVersion {
		t.Fatal("wrong schema version")
	}
	checkError(t, s.IntegrityCheck(context.Background()), nil)
}
