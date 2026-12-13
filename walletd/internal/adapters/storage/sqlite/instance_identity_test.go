//go:build linux || darwin

package sqlite

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

func seedIdentityParents(t *testing.T, s *Store) {
	t.Helper()
	p := instanceFixture()
	p["state"] = "UNINITIALIZED"
	p["owner_public_key_version"] = 0
	checkError(t, insertFixture(s.db, "instance_metadata", p), nil)
	op := operationFixture()
	op["kind"] = "INSTANCE_INIT"
	op["state"] = "RUNNING"
	checkError(t, insertFixture(s.db, "operation_records", op), nil)
}

func identityFixtures() (identitymodel.InstanceInitBinding, identitymodel.InstanceIdentityRecord) {
	at := repoVersion().CreatedAt
	b := identitymodel.InstanceInitBinding{Intent: identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: "instance-1", NodeRole: domaincore.RoleLocal, Environment: "test"}, OperationID: "operation-1", OwnerPublicKey: identitymodel.IdentityPublicKey{1}}, BodyHash: identitymodel.MessageDigest{2}, CreatedAt: at}
	r := identitymodel.InstanceIdentityRecord{InstanceID: "instance-1", OperationID: "operation-1", DevicePublicKey: identitymodel.IdentityPublicKey{3}, DeviceKeyID: identitymodel.SigningKeyID{4}, AuditPublicKey: identitymodel.IdentityPublicKey{5}, AuditKeyID: identitymodel.SigningKeyID{6}, OwnerCommandHash: identitymodel.MessageDigest{7}, CreatedAt: at}
	return b, r
}

func TestInstanceIdentityRepositoryAtomicImmutableAndScoped(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedIdentityParents(t, s)
	b, r := identityFixtures()
	write := func(tx storageports.TxPorts) error {
		if err := tx.InstanceIdentity().CreateBinding(tx.Context(), b); err != nil {
			return err
		}
		return tx.InstanceIdentity().CreateIdentity(tx.Context(), r)
	}
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if err := write(tx); err != nil {
			return err
		}
		return domaincore.ErrInvalidTransition
	}), domaincore.ErrInvalidTransition)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		got, err := tx.InstanceIdentity().GetBinding(tx.Context(), "instance-1")
		checkError(t, err, domaincore.ErrNotFound)
		if got != (identitymodel.InstanceInitBinding{}) {
			t.Fatal("partial binding")
		}
		return write(tx)
	}), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	var escaped storageports.InstanceIdentityRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		escaped = tx.InstanceIdentity()
		got, err := escaped.GetBinding(tx.Context(), "instance-1")
		checkError(t, err, nil)
		if got != b {
			t.Fatal("binding roundtrip")
		}
		identity, err := escaped.GetIdentity(tx.Context(), "instance-1")
		checkError(t, err, nil)
		if identity != r {
			t.Fatal("identity roundtrip")
		}
		checkError(t, escaped.CreateBinding(tx.Context(), b), domaincore.ErrAlreadyExists)
		checkError(t, escaped.CreateIdentity(tx.Context(), r), domaincore.ErrAlreadyExists)
		_, err = escaped.GetBinding(tx.Context(), "other")
		checkError(t, err, domaincore.ErrScopeMismatch)
		_, err = escaped.GetIdentity(tx.Context(), "other")
		checkError(t, err, domaincore.ErrScopeMismatch)
		wrong := b
		wrong.Intent.Environment = "other"
		checkError(t, escaped.CreateBinding(tx.Context(), wrong), domaincore.ErrScopeMismatch)
		bad := r
		bad.OperationID = "other"
		checkError(t, escaped.CreateIdentity(tx.Context(), bad), domaincore.ErrScopeMismatch)
		return nil
	}), nil)
	got, err := escaped.GetIdentity(context.Background(), "instance-1")
	checkError(t, err, domaincore.ErrTransactionClosed)
	if got != (identitymodel.InstanceIdentityRecord{}) {
		t.Fatal("escaped identity")
	}
	checkError(t, escaped.CreateBinding(context.Background(), b), domaincore.ErrTransactionClosed)
}

func TestInstanceIdentitySQLConstraintsAndCorruptReads(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedIdentityParents(t, s)
	b, r := identityFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if err := tx.InstanceIdentity().CreateBinding(tx.Context(), b); err != nil {
			return err
		}
		return tx.InstanceIdentity().CreateIdentity(tx.Context(), r)
	}), nil)
	for _, q := range []string{
		"UPDATE instance_init_bindings SET owner_public_key=zeroblob(32)",
		"UPDATE instance_init_bindings SET body_hash=X'01'",
		"UPDATE instance_init_bindings SET operation_id='missing'",
		"UPDATE instance_init_bindings SET created_at='not-a-date'",
		"UPDATE instance_initial_identities SET device_public_key=audit_public_key",
		"UPDATE instance_initial_identities SET device_key_id=audit_key_id",
		"UPDATE instance_initial_identities SET owner_command_hash=zeroblob(32)",
		"UPDATE instance_initial_identities SET operation_id='missing'",
		"UPDATE instance_initial_identities SET device_public_key='text-is-not-bytes'",
	} {
		_, err := s.db.Exec(q)
		requireConstraint(t, err)
	}
	for _, kind := range []string{"binding", "identity"} {
		err := s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
			db := tx.(*transactionPorts).scope.tx
			_, err := db.Exec("PRAGMA ignore_check_constraints=ON")
			checkError(t, err, nil)
			defer db.Exec("PRAGMA ignore_check_constraints=OFF")
			if kind == "binding" {
				_, err = db.Exec("UPDATE instance_init_bindings SET owner_public_key=X'01'")
				checkError(t, err, nil)
				got, err := tx.InstanceIdentity().GetBinding(tx.Context(), "instance-1")
				checkError(t, err, domaincore.ErrStorageFailure)
				if got != (identitymodel.InstanceInitBinding{}) {
					t.Fatal("corrupt binding escaped")
				}
			} else {
				_, err = db.Exec("UPDATE instance_initial_identities SET device_key_id=X'01'")
				checkError(t, err, nil)
				got, err := tx.InstanceIdentity().GetIdentity(tx.Context(), "instance-1")
				checkError(t, err, domaincore.ErrStorageFailure)
				if got != (identitymodel.InstanceIdentityRecord{}) {
					t.Fatal("corrupt identity escaped")
				}
			}
			return nil
		})
		checkError(t, err, domaincore.ErrStorageFailure)
	}
}

func TestInstanceIdentityReopenPreservesWrappedKeys(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	seedSecretParents(t, initialStore)
	checkError(t, initialStore.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { putFixtures(t, tx); return nil }), nil)
	s := reopenBaselineStore(t, initialStore, opts)
	for _, table := range []string{"instance_init_bindings", "instance_initial_identities"} {
		var count, strict int
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count), nil)
		checkError(t, s.db.QueryRow("SELECT strict FROM pragma_table_list WHERE name=?", table).Scan(&strict), nil)
		if count != 0 || strict != 1 {
			t.Fatal("reopen invented identity or non-strict schema")
		}
	}
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		got, v, err := tx.InstanceKeys().Get(tx.Context(), "instance-1")
		wantVersion(t, v, err, 1, nil)
		expected, _, _, _ := secretFixtures(t)
		if !reflect.DeepEqual(got, expected) {
			t.Fatal("reopen changed wrapped IDK")
		}
		return nil
	}), nil)
	checkError(t, s.IntegrityCheck(context.Background()), nil)
}
