//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"golang.org/x/crypto/argon2"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func addSecretCanary(t *testing.T, scan *canary.Scanner, label string, secret secretmodel.SecretBytes) {
	t.Helper()
	expect(t, secret.Use(func(raw []byte) error { scan.Add(t, label, raw); return nil }), nil)
}

// Independently reconstruct the synthetic fixture's actual KEK for scanning;
// production never exports or retains KEK. These extra test copies are cleared.
func addKEKCanary(t *testing.T, scan *canary.Scanner, label string, pwd secretmodel.SecretBytes, w secretmodel.WrappedKeyMaterial) {
	t.Helper()
	p, err := secretmodel.ParseArgon2idParameters(w.KDFParameters)
	expect(t, err, nil)
	expect(t, pwd.Use(func(raw []byte) error {
		key := argon2.IDKey(raw, w.Salt, p.Iterations, p.MemoryKiB, p.Parallelism, uint32(p.KeyBytes))
		defer clear(key)
		scan.Add(t, label, key)
		return nil
	}), nil)
}

func readAcceptanceBlob(t *testing.T, store storageports.UnitOfWork, key secretmodel.SecretKey) secretmodel.EncryptedSecretEnvelope {
	t.Helper()
	var blob secretmodel.EncryptedSecretEnvelope
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var version domaincore.StateVersion
		var err error
		blob, version, err = tx.Secrets().Get(tx.Context(), key)
		if err == nil && version != 1 {
			t.Fatal("unexpected secret CAS version")
		}
		return err
	}), nil)
	return blob
}

func TestSecretAcceptanceCanariesAndBackupRestore(t *testing.T) {
	ctx := context.Background()
	scan := canary.New(t)
	// This fixture supplies already-registered public metadata; it does not
	// exercise the Owner/Device initialization workflow.
	store, opts := serviceStore(t)
	expect(t, store.Close(ctx), nil)
	root := filepath.Dir(opts.Directory.Path)
	// Capture default logging before any cryptographic operation runs.
	logFile, err := os.OpenFile(filepath.Join(root, "events.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, logFile.Close(), nil) })
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logFile, nil)))
	defer slog.SetDefault(previousLogger)
	opts.BackupDirectory = filepath.Join(root, "backups")
	store, err = sqlite.Open(ctx, opts)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, store.Close(ctx), nil) })
	for _, ref := range []domaincore.WalletRef{walletRef("a"), walletRef("b")} {
		seedServiceWallet(t, store, ref, domaincore.WalletLocalHD)
	}
	r, err := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, err, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	old := testSecret(t, "CANARY-Acceptance-Old-Password-4bc9")
	next := testSecret(t, "CANARY-Acceptance-New-Password-a682")
	addSecretCanary(t, scan, "old-password", old)
	addSecretCanary(t, scan, "new-password", next)
	instanceEnvelope, err := r.Instances().Create(ctx, testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: old})
	expect(t, err, nil)
	addKEKCanary(t, scan, "instance-kek", old, instanceEnvelope.WrappedIDK)
	for _, ref := range []domaincore.WalletRef{walletRef("a"), walletRef("b")} {
		e, err := r.Wallets().Create(ctx, ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: old})
		expect(t, err, nil)
		addKEKCanary(t, scan, "wallet-kek-"+string(ref.WalletID), old, e.WrappedWDK)
	}
	instanceLease := unsealRuntime(t, r, old)
	leaseA := unlockWallet(t, r, old, walletRef("a"))
	leaseB := unlockWallet(t, r, old, walletRef("b"))
	scan.Add(t, "instance-token", instanceLease.Token[:])
	scan.Add(t, "wallet-a-token", leaseA.Token[:])
	scan.Add(t, "wallet-b-token", leaseB.Token[:])
	var cacheBuffers [][]byte // Test-only observation, read after Close drains.
	for _, scope := range []secretmodel.SecretScope{instanceScope(testInstance), walletScope(leaseA.Ref), walletScope(leaseB.Ref)} {
		entry, err := r.cache.current(scope)
		expect(t, err, nil)
		expect(t, entry.key.Use(func(raw []byte) error {
			scan.Add(t, "data-key-"+string(scope.Kind)+"-"+string(scope.WalletID), raw)
			cacheBuffers = append(cacheBuffers, raw)
			return nil
		}), nil)
	}
	ih, err := r.Instances().Open(ctx, testInstance, instanceLease)
	expect(t, err, nil)
	defer ih.Destroy()
	wh, err := r.Wallets().Open(ctx, leaseA.Ref, leaseA)
	expect(t, err, nil)
	defer wh.Destroy()
	aads := []secretmodel.SecretAAD{
		{Secret: secretmodel.SecretKey{Scope: ih.Scope(), Type: secretmodel.SecretDeviceAudit, LogicalKey: "primary"}, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, EnvelopeVersion: 1},
		{Secret: secretmodel.SecretKey{Scope: wh.Scope(), Type: secretmodel.SecretSeed, LogicalKey: "seed"}, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-a", DataKeyVersion: 1, EnvelopeVersion: 1},
	}
	plains := []secretmodel.SecretBytes{testSecret(t, "CANARY-Synthetic-Device-Material-097e"), testSecret(t, "CANARY-Synthetic-Wallet-Material-80ac")}
	handles := []secretmodel.DataKeyHandle{ih, wh}
	cipher := envelopecipher.XChaCha20Poly1305{}
	blobs := make([]secretmodel.EncryptedSecretEnvelope, len(aads))
	for i, aad := range aads {
		addSecretCanary(t, scan, fmt.Sprintf("secret-%d", i), plains[i])
		key, err := handles[i].Derive(aad.Secret.Type.Purpose())
		expect(t, err, nil)
		addSecretCanary(t, scan, fmt.Sprintf("purpose-key-%d", i), key)
		key.Destroy()
		blobs[i], err = cipher.Encrypt(ctx, plains[i], aad, handles[i])
		expect(t, err, nil)
		expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			_, err := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blobs[i])
			return err
		}), nil)
	}

	// Capture the default logger as well as explicit formatting and container
	// encoding attempts. No application log statements are invented for the test.
	var formatted bytes.Buffer
	values := []any{old, next, plains[0], plains[1], ih, wh, instanceLease, leaseA, leaseB, instanceEnvelope, blobs,
		secretmodel.UnlockRequest{Password: old}, secretmodel.PasswordChangeRequest{OldPassword: old, NewPassword: next}}
	for _, value := range values {
		container := struct{ Value any }{value}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
			fmt.Fprintf(&formatted, verb, container)
		}
		slog.Info("synthetic serialization probe", "value", value, "container", container)
		encoded, err := json.Marshal(container)
		expect(t, err, domaincore.ErrSecretEncoding)
		if len(encoded) != 0 {
			t.Fatal("JSON returned secret-bearing payload")
		}
		fmt.Fprintln(&formatted, err)
	}
	// Gob can write type metadata before refusing a value: scan all output.
	var binary bytes.Buffer
	err = gob.NewEncoder(&binary).Encode(struct{ Value secretmodel.SecretBytes }{old})
	expect(t, err, domaincore.ErrSecretEncoding)
	scan.Check(t, "gob partial output", binary.Bytes())
	scan.Check(t, "formatted output", formatted.Bytes())
	expect(t, os.WriteFile(filepath.Join(root, "format.snapshot"), formatted.Bytes(), 0600), nil)
	ih.Destroy()
	wh.Destroy()

	changed, err := r.PasswordChanges().ChangeWalletPassword(ctx, leaseA.Ref, secretmodel.PasswordChangeRequest{
		OperationID: "acceptance-password-change", OldPassword: old, NewPassword: next,
	})
	expect(t, err, nil)
	if !changed.Applied || changed.CredentialVersion != 2 || changed.DataKeyVersion != 1 {
		t.Fatal("password change did not preserve the data key generation")
	}
	updated, err := r.wallets.read(ctx, leaseA.Ref, false)
	expect(t, err, nil)
	addKEKCanary(t, scan, "wallet-a-new-kek", next, updated.envelope.WrappedWDK)
	for i, aad := range aads {
		if !reflect.DeepEqual(readAcceptanceBlob(t, store, aad.Secret), blobs[i]) {
			t.Fatal("password change rewrote secret ciphertext")
		}
	}
	_, err = r.WalletLocker().Unlock(ctx, leaseA.Ref, unlockRequest(old, secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrSecretAuthentication)
	slog.Info("rejected old credential", "error", err)
	id, err := store.Backup(ctx)
	expect(t, err, nil)
	if id == "" {
		t.Fatal("backup omitted identity")
	}
	expect(t, logFile.Sync(), nil)
	seen := scan.Tree(t, root)
	for _, path := range []string{"instance/walletd.db", "instance/walletd.db-wal", "instance/walletd.db-shm", "events.log", "format.snapshot", "backups/" + string(id) + "/walletd.db"} {
		if !seen[path] {
			t.Fatal("missing required canary scan surface: " + path)
		}
	}
	wal, err := os.Stat(filepath.Join(opts.Directory.Path, "walletd.db-wal"))
	expect(t, err, nil)
	if wal.Size() == 0 {
		t.Fatal("canary scan did not cover an active WAL")
	}
	closeRuntime(t, r)
	for _, raw := range cacheBuffers {
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("runtime retained owned data-key buffer after Close")
		}
	}
	expect(t, store.Close(ctx), nil)
	scan.Tree(t, root) // Also scan checkpointed DB and remaining temp artifacts.

	// Copy only a completed snapshot into an isolated private test directory.
	// This is a restore verification, not a production restore/auto-resume API.
	restoredPath := filepath.Join(root, "restored")
	expect(t, os.Mkdir(restoredPath, 0700), nil)
	data, err := os.ReadFile(filepath.Join(opts.BackupDirectory, string(id), localfs.DatabaseFileName))
	expect(t, err, nil)
	expect(t, os.WriteFile(filepath.Join(restoredPath, localfs.DatabaseFileName), data, 0600), nil)
	clear(data)
	restored, err := sqlite.Open(ctx, sqlite.Options{Directory: localfs.Options{Path: restoredPath, DevelopmentMode: true}})
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, restored.Close(ctx), nil) })
	expect(t, restored.IntegrityCheck(ctx), nil)
	rr, err := NewKeyRuntime(restored, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, err, nil)
	t.Cleanup(func() { closeRuntime(t, rr) })
	restoredInstance, err := rr.instances.read(ctx, testInstance, false)
	expect(t, err, nil)
	restoredWallet, err := rr.wallets.read(ctx, leaseA.Ref, false)
	expect(t, err, nil)
	if restoredInstance.version != 1 || !reflect.DeepEqual(restoredInstance.envelope, instanceEnvelope) ||
		restoredWallet.version != updated.version || !reflect.DeepEqual(restoredWallet.envelope, updated.envelope) {
		t.Fatal("backup changed wrapped keys, context hashes or versions")
	}
	_, err = rr.Instances().Open(ctx, testInstance, instanceLease)
	expect(t, err, domaincore.ErrInstanceSealed)
	_, err = rr.Wallets().Open(ctx, leaseA.Ref, leaseA)
	expect(t, err, domaincore.ErrInstanceSealed)
	rootLease := unsealRuntime(t, rr, old)
	_, err = rr.WalletLocker().Unlock(ctx, leaseA.Ref, unlockRequest(old, secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrSecretAuthentication)
	walletLease := unlockWallet(t, rr, next, leaseA.Ref)
	ri, err := rr.Instances().Open(ctx, testInstance, rootLease)
	expect(t, err, nil)
	defer ri.Destroy()
	rw, err := rr.Wallets().Open(ctx, leaseA.Ref, walletLease)
	expect(t, err, nil)
	defer rw.Destroy()
	restoredHandles := []secretmodel.DataKeyHandle{ri, rw}
	for i, aad := range aads {
		blob := readAcceptanceBlob(t, restored, aad.Secret)
		if !reflect.DeepEqual(blob, blobs[i]) {
			t.Fatal("backup changed envelope metadata or ciphertext")
		}
		plain, err := cipher.Decrypt(ctx, blob, aad, restoredHandles[i])
		expect(t, err, nil)
		expect(t, plain.Use(func(got []byte) error {
			return plains[i].Use(func(want []byte) error {
				if !bytes.Equal(got, want) {
					t.Fatal("restored plaintext differs")
				}
				return nil
			})
		}), nil)
		plain.Destroy()
		// Recomputing the unkeyed hash must not bypass full AEAD authentication.
		wrong := aad
		wrong.Secret.LogicalKey = "different"
		var encoded secretmodel.EncodedSecretAAD
		if i == 0 {
			encoded, err = secretmodel.BuildInstanceSecretAAD(wrong)
		} else {
			encoded, err = secretmodel.BuildWalletSecretAAD(wrong)
		}
		expect(t, err, nil)
		blob.AADHash, err = encoded.Hash()
		expect(t, err, nil)
		plain, err = cipher.Decrypt(ctx, blob, wrong, restoredHandles[i])
		expect(t, err, domaincore.ErrSecretAuthentication)
		if plain.Len() != 0 {
			t.Fatal("restored tampered binding released plaintext")
		}
	}
	resolved, err := rr.PasswordChanges().Resolve(ctx, walletScope(leaseA.Ref), "acceptance-password-change")
	expect(t, err, nil)
	if !reflect.DeepEqual(changed, resolved) {
		t.Fatal("backup lost password-change receipt")
	}
	ri.Destroy()
	rw.Destroy()
	closeRuntime(t, rr)
	expect(t, restored.Close(ctx), nil)
	expect(t, logFile.Sync(), nil)
	scan.Tree(t, root)
}
