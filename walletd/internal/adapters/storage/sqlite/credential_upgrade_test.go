//go:build linux || darwin

package sqlite

import (
	"context"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

func TestCredentialReopenPreservesIdentityAndRequiresExplicitRegistration(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	seedIdentityParents(t, initialStore)
	codec, err := canonicalcbor.New()
	checkError(t, err, nil)
	signatures, err := identity.New(codec)
	checkError(t, err, nil)
	intent := identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: "instance-1", NodeRole: domaincore.RoleLocal, Environment: "test"}, OperationID: "operation-1", OwnerPublicKey: credentialKeyFixture(41).PublicKey}
	body, err := codec.HashInstanceInitIntent(intent)
	checkError(t, err, nil)
	binding := identitymodel.InstanceInitBinding{Intent: intent, BodyHash: body, CreatedAt: repoVersion().CreatedAt}
	device, audit := credentialKeyFixture(42), credentialKeyFixture(43)
	receipt := identitymodel.InstanceIdentityRecord{InstanceID: "instance-1", OperationID: "operation-1", DevicePublicKey: device.PublicKey, DeviceKeyID: device.KeyID, AuditPublicKey: audit.PublicKey, AuditKeyID: audit.KeyID, OwnerCommandHash: identitymodel.MessageDigest{1}, CreatedAt: binding.CreatedAt}
	wrapped := secretmodel.InstanceKeyEnvelope{InstanceID: "instance-1", DataKeyVersion: 1, WrappedIDK: keyFixture(t, secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"})}
	// Shape-only ciphertext fixture. Public registration does not claim this
	// proves decryption; the runtime unseal tests use real AEAD.
	checkError(t, initialStore.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		if _, e := tx.InstanceKeys().Put(ctx, "instance-1", nil, wrapped); e != nil {
			return e
		}
		hash, e := intent.InstanceInitParameters.BindingHash()
		if e != nil {
			return e
		}
		_, e = tx.Idempotency().CreateOrGet(ctx, storagemodel.IdempotencyRecord{Ref: storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, CallerID: "instance-initializer", Kind: domaincore.OperationInstanceInit, Key: "prepare-idk-v1"}, BodyHash: hash, OperationID: "operation-1", CreatedAt: binding.CreatedAt})
		if e != nil {
			return e
		}
		if e = tx.InstanceIdentity().CreateBinding(ctx, binding); e != nil {
			return e
		}
		_, _, _, encrypted := secretFixtures(t)
		encrypted.Purpose = secretmodel.PurposeDeviceAudit
		for _, key := range []secretmodel.SecretKey{receipt.DeviceSecret(), receipt.AuditSecret()} {
			if _, e = tx.Secrets().Put(ctx, key, nil, encrypted); e != nil {
				return e
			}
		}
		if e = tx.InstanceIdentity().CreateIdentity(ctx, receipt); e != nil {
			return e
		}
		if e = tx.Replay().InitializeOwnerChain(ctx, receipt.InstanceID); e != nil {
			return e
		}
		parent, e := tx.Instances().Get(ctx, "instance-1")
		if e != nil {
			return e
		}
		parent.State = domaincore.InstanceInitialized
		parent.OwnerPublicKeyVersion = 1
		parent.Version++
		parent.UpdatedAt = binding.CreatedAt
		if e = tx.Instances().CompareAndSet(ctx, 1, parent); e != nil {
			return e
		}
		op, e := tx.Operations().Get(ctx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, OperationID: "operation-1"})
		if e != nil {
			return e
		}
		op.State = domaincore.OperationSucceeded
		op.Version++
		op.UpdatedAt = binding.CreatedAt
		op.Result, e = json.Marshal(receipt)
		if e != nil {
			return e
		}
		return tx.Operations().CompareAndSet(ctx, 1, op)
	}), nil)
	s := reopenBaselineStore(t, initialStore, opts)
	var head int
	checkError(t, s.db.QueryRow("PRAGMA user_version").Scan(&head), nil)
	if head != expectedSchemaVersion {
		t.Fatal("wrong schema version")
	}
	for _, table := range []string{"owner_credentials", "device_credentials", "agent_credentials"} {
		var count, strict int
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count), nil)
		checkError(t, s.db.QueryRow("SELECT strict FROM pragma_table_list WHERE name=?", table).Scan(&strict), nil)
		if count != 0 || strict != 1 {
			t.Fatal("reopen invented trust or relaxed schema")
		}
	}
	registrar, err := keyruntime.NewInitialCredentialRegistrar(s, codec, signatures)
	checkError(t, err, nil)
	checkError(t, registrar.Ensure(context.Background(), "instance-1"), nil)
	checkError(t, registrar.Ensure(context.Background(), "instance-1"), nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		got, version, e := tx.InstanceKeys().Get(ctx, "instance-1")
		wantVersion(t, version, e, 1, nil)
		if !reflect.DeepEqual(got, wrapped) {
			t.Fatal("reopen changed Wrapped IDK")
		}
		original, e := tx.InstanceIdentity().GetIdentity(ctx, "instance-1")
		if e != nil {
			return e
		}
		if original != receipt {
			t.Fatal("import changed initial receipt")
		}
		owner, e := tx.Identity().GetActiveOwner(ctx, "instance-1")
		if e != nil {
			return e
		}
		if owner.Key.PublicKey != intent.OwnerPublicKey || owner.Ref.CredentialVersion != 1 {
			t.Fatal("wrong imported Owner")
		}
		return nil
	}), nil)
	var agents int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM agent_credentials").Scan(&agents), nil)
	if agents != 0 {
		t.Fatal("bootstrap invented Agent")
	}
	checkError(t, s.IntegrityCheck(context.Background()), nil)
}
