//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"testing"
)

// Test-only handle. Production lease/cache services are implemented later.
// Embed SecretBytes for its redacted formatting and forbidden serialization.
type storageTestHandle struct {
	secretmodel.SecretBytes
	binding secretmodel.DataKeyContext
}

func (h storageTestHandle) Scope() secretmodel.SecretScope { return h.binding.Scope }

func (h storageTestHandle) KeyVersion() secretmodel.DataKeyVersion { return h.binding.DataKeyVersion }

func (h storageTestHandle) Derive(p secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
	return (keyderivation.HKDFSHA256{}).Derive(h.SecretBytes, h.binding, p)
}

var _ secretmodel.DataKeyHandle = storageTestHandle{}

func TestRealSecretEncryptionPersistsAndRewrapsAtomically(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	_, wallet, key, _ := secretFixtures(t)
	passwordBytes := []byte("CANARY-password-for-storage-integration-only")
	dataKeyBytes := []byte("CANARY-WDK-32-byte-test-material")
	plainBytes := []byte("CANARY-seed-material-for-storage-integration-only")
	secret := func(raw []byte) secretmodel.SecretBytes {
		b, err := secretmodel.NewSecretBytes(raw)
		checkError(t, err, nil)
		t.Cleanup(b.Destroy)
		return b
	}
	pwd := secret(passwordBytes)
	rawKey := secret(dataKeyBytes)
	plain := secret(plainBytes)
	binding := secretmodel.DataKeyContext{Scope: key.Scope, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1}
	wrapCtx := secretmodel.KeyWrapContext{Scope: key.Scope, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, ProtectorID: secretmodel.ProtectorPassword}
	aad := secretmodel.SecretAAD{Secret: key, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-1", DataKeyVersion: 1, EnvelopeVersion: 1}
	cipher := envelopecipher.XChaCha20Poly1305{}
	protector := password.PasswordProtector{}
	wrapped, err := protector.WrapKey(ctx, rawKey, secretmodel.WrapKeyRequest{Password: pwd, Context: wrapCtx})
	checkError(t, err, nil)
	blob, err := cipher.Encrypt(ctx, plain, aad, storageTestHandle{rawKey, binding})
	checkError(t, err, nil)
	wallet.WrappedWDK = wrapped
	checkError(t, s.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		v, err := p.WalletKeys().Put(p.Context(), wallet.Ref, nil, wallet)
		wantVersion(t, v, err, 1, nil)
		_, err = p.Secrets().Put(p.Context(), key, nil, blob)
		return err
	}), nil)
	// Inspect live DB and WAL before checkpoint, then check reopen/decryption.
	scanCanaries := func() {
		for _, name := range []string{"walletd.db", "walletd.db-wal"} {
			data, err := os.ReadFile(filepath.Join(opts.Directory.Path, name))
			if os.IsNotExist(err) && name == "walletd.db-wal" {
				continue
			}
			checkError(t, err, nil)
			for _, canary := range [][]byte{passwordBytes, dataKeyBytes, plainBytes} {
				if bytes.Contains(data, canary) {
					t.Fatal("plaintext canary in storage")
				}
			}
		}
	}
	scanCanaries()
	checkError(t, s.Close(ctx), nil)
	s = openStore(t, opts)
	var stored secretmodel.WalletKeyEnvelope
	var storedBlob secretmodel.EncryptedSecretEnvelope
	checkError(t, s.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		var err error
		stored, _, err = p.WalletKeys().Get(p.Context(), wallet.Ref)
		if err != nil {
			return err
		}
		storedBlob, _, err = p.Secrets().Get(p.Context(), key)
		return err
	}), nil)
	unlocked, err := protector.UnwrapKey(ctx, stored.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: pwd, Context: wrapCtx})
	checkError(t, err, nil)
	defer unlocked.Destroy()
	decrypted, err := cipher.Decrypt(ctx, storedBlob, aad, storageTestHandle{unlocked, binding})
	checkError(t, err, nil)
	defer decrypted.Destroy()
	checkError(t, decrypted.Use(func(p []byte) error {
		if !bytes.Equal(p, plainBytes) {
			t.Fatal("plaintext mismatch")
		}
		return nil
	}), nil)
	// A stored copy under another wallet still cannot be authenticated there.
	otherBinding := binding
	otherBinding.Scope.WalletID = "wallet-2"
	otherAAD := aad
	otherAAD.Secret.Scope = otherBinding.Scope
	_, err = cipher.Decrypt(ctx, storedBlob, otherAAD, storageTestHandle{unlocked, otherBinding})
	checkError(t, err, domaincore.ErrSecretAuthentication)
	nextPwd := secret([]byte("CANARY-new-password-for-storage-integration-only"))
	nextWrapped, err := protector.WrapKey(ctx, unlocked, secretmodel.WrapKeyRequest{Password: nextPwd, Context: wrapCtx})
	checkError(t, err, nil)
	next := stored.Clone()
	next.WrappedWDK = nextWrapped
	expected := domaincore.StateVersion(1)
	checkError(t, s.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		_, err := p.WalletKeys().Put(p.Context(), next.Ref, &expected, next)
		return err
	}), nil)
	checkError(t, s.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		var err error
		var v domaincore.StateVersion
		stored, v, err = p.WalletKeys().Get(p.Context(), wallet.Ref)
		wantVersion(t, v, err, 2, nil)
		after, v, err := p.Secrets().Get(p.Context(), key)
		wantVersion(t, v, err, 1, nil)
		if !bytes.Equal(after.Ciphertext, blob.Ciphertext) || after.DataKeyVersion != 1 {
			t.Fatal("rewrap changed secret")
		}
		return nil
	}), nil)
	_, err = protector.UnwrapKey(ctx, stored.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: pwd, Context: wrapCtx})
	checkError(t, err, domaincore.ErrSecretAuthentication)
	nextKey, err := protector.UnwrapKey(ctx, stored.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: nextPwd, Context: wrapCtx})
	checkError(t, err, nil)
	defer nextKey.Destroy()
	checkError(t, nextKey.Use(func(p []byte) error {
		if !bytes.Equal(p, dataKeyBytes) {
			t.Fatal("rewrap changed key")
		}
		return nil
	}), nil)
	scanCanaries()
}
