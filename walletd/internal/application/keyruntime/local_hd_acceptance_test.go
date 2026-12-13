//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
)

// Scan actual test workflow outputs, default logs, live DB/WAL, a database
// snapshot, the encrypted recovery file, and an explicitly PUBLIC audit fixture.
// No production audit/activation/transport capability is fabricated here.
func TestLocalHDAcceptanceCanariesFullLifecycleAndRestart(t *testing.T) {
	ctx := context.Background()
	scan := canary.New(t)
	artifacts, e := filepath.EvalSymlinks(t.TempDir())
	expect(t, e, nil)
	logFile, e := os.OpenFile(filepath.Join(artifacts, "events.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, logFile.Close(), nil) })
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logFile, nil)))
	defer slog.SetDefault(previousLogger)
	store, opts := emptyInitStore(t)
	expect(t, store.Close(ctx), nil)
	opts.BackupDirectory = filepath.Join(artifacts, "database-backups")
	store, e = sqlite.Open(ctx, opts)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, store.Close(ctx), nil) })
	init := identityInitializer(t, store, false)
	q := identityInitRequest(t, init)
	_, e = init.Initialize(ctx, q)
	expect(t, e, nil)
	newRuntime := func(store storageports.UnitOfWork) *KeyRuntime {
		r, e := NewIdentityKeyRuntime(store, entropy.System{}, init.deriver, init.protectors, init.cipher, init.intentCodec, init.signatures, runtimeOptions(), domaincore.RoleLocal)
		expect(t, e, nil)
		t.Cleanup(func() { closeRuntime(t, r) })
		return r
	}
	r := newRuntime(store)
	ilease := unsealRuntime(t, r, q.Password)
	creation, e := NewWalletCreationRuntime(r, init.cipher)
	expect(t, e, nil)
	candidates, e := wallet.NewLocalHDCandidates(creation, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	// A nonzero public vector avoids treating SQLite's zero-filled free space
	// as leaked entropy. Keep the canary pattern itself exact and unfiltered.
	words := testSecret(t, hdvectors.BIP39(t)["english"][12].Mnemonic)
	phrase := testSecret(t, "  CANARY-HD-passphrase-cafe\u0301-e2a914  ")
	m, e := (bip39mnemonic.Importer{}).Import(ctx, words, &phrase)
	expect(t, e, nil)
	defer m.Destroy()
	for label, secret := range map[string]secretmodel.SecretBytes{"words": words, "phrase-input": phrase, "normalized-phrase": *m.Passphrase, "seed": m.Seed, "entropy": m.Entropy, "password": q.Password} {
		addSecretCanary(t, scan, label, secret)
	}
	creationRequest := walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "chapter-acceptance-create", Lease: ilease, Password: q.Password}
	candidate, e := candidates.ImportMnemonic(ctx, creationRequest, words, &phrase)
	expect(t, e, nil)
	again, e := candidates.ImportMnemonic(ctx, creationRequest, words, &phrase)
	expect(t, e, nil)
	if again != candidate {
		t.Fatal("creation retry changed durable root identity")
	}
	leaseRequest := secretmodel.UnlockRequest{Password: q.Password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase}}}
	lease, e := r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, leaseRequest)
	expect(t, e, nil)
	scan.Add(t, "instance-lease", ilease.Token[:])
	scan.Add(t, "wallet-lease", lease.Token[:])
	var cacheBuffers [][]byte // Test-only aliases, read only after runtime drain.
	for _, scope := range []secretmodel.SecretScope{instanceScope(testInstance), walletScope(candidate.Wallet.Ref)} {
		entry, e := r.cache.current(scope)
		expect(t, e, nil)
		expect(t, entry.key.Use(func(raw []byte) error {
			scan.Add(t, "cached-data-key", raw)
			cacheBuffers = append(cacheBuffers, raw)
			return nil
		}), nil)
	}
	a, e := NewWalletDerivationRuntime(r, init.cipher, localhd.BIP32Deriver{})
	expect(t, e, nil)
	derivation, e := wallet.NewLocalHDDerivation(a, localhd.BIP32Deriver{})
	expect(t, e, nil)
	path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	expect(t, e, nil)
	// Test-only SDK observation adds the exact private representations of THIS
	// wallet/path to the scanner. Production has no private serialization API.
	expect(t, m.Seed.Use(func(raw []byte) error {
		root, e := hdkeychain.NewMaster(raw, &chaincfg.MainNetParams)
		if e != nil {
			return e
		}
		defer root.Zero()
		scan.Add(t, "root-xprv", []byte(root.String()))
		privateRoot, e := root.ECPrivKey()
		if e != nil {
			return e
		}
		defer privateRoot.Zero()
		rootScalar := privateRoot.Serialize()
		defer clear(rootScalar)
		scan.Add(t, "root-private-scalar", rootScalar)
		node := root
		defer func() { node.Zero() }()
		indices, e := path.Indices()
		if e != nil {
			return e
		}
		for _, index := range indices {
			child, e := node.Derive(index)
			if e != nil {
				return e
			}
			if node != root {
				node.Zero()
			}
			node = child
		}
		scan.Add(t, "child-xprv", []byte(node.String()))
		private, e := node.ECPrivKey()
		if e != nil {
			return e
		}
		defer private.Zero()
		encoded := private.Serialize()
		defer clear(encoded)
		scan.Add(t, "child-private-scalar", encoded)
		return nil
	}), nil)
	dq := walletmodel.LocalHDDeriveRequest{Root: candidate.Root.Creation.Binding, BackendID: walletmodel.LocalHDBackendID, Path: path, Lease: lease}
	public, e := derivation.DerivePublic(ctx, dq)
	expect(t, e, nil)
	var output bytes.Buffer
	probe := func(value any) {
		container := struct{ Value any }{value}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
			fmt.Fprintf(&output, verb, container)
		}
		slog.Info("synthetic chapter encoding probe", "container", container)
		raw, err := json.Marshal(container)
		scan.Check(t, "JSON output", raw)
		fmt.Fprintln(&output, err)
		var binary bytes.Buffer
		err = gob.NewEncoder(&binary).Encode(container)
		scan.Check(t, "Gob partial output", binary.Bytes())
		fmt.Fprintln(&output, err)
	}
	for _, v := range []any{m, words, phrase, creationRequest, ilease, lease, candidate, public} {
		probe(v)
	}
	expect(t, derivation.DerivePrivateHandle(ctx, dq, func(child walletmodel.ChildKeyHandle) error {
		runtime.GC()
		probe(child)
		return nil
	}), nil)
	before, e := r.wallets.read(ctx, candidate.Wallet.Ref, false)
	expect(t, e, nil)
	addKEKCanary(t, scan, "old-wallet-kek", q.Password, before.envelope.WrappedWDK)
	seedRef, e := candidate.Root.Secret(secretmodel.SecretSeed)
	expect(t, e, nil)
	seedBlob := readAcceptanceBlob(t, store, seedRef)
	next := testSecret(t, "CANARY-HD-new-unlock-password-52c941")
	addSecretCanary(t, scan, "new-password", next)
	_, e = r.PasswordChanges().ChangeWalletPassword(ctx, candidate.Wallet.Ref, secretmodel.PasswordChangeRequest{OperationID: "chapter-acceptance-password", OldPassword: q.Password, NewPassword: next})
	expect(t, e, nil)
	if got, err := derivation.DerivePublic(ctx, dq); err == nil || got != (walletmodel.DerivedPublicKey{}) {
		t.Fatal("old lease survived password change")
	} else {
		probe(err)
	}
	_, e = r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, leaseRequest)
	expect(t, e, domaincore.ErrSecretAuthentication)
	probe(e)
	leaseRequest.Password = next
	lease, e = r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, leaseRequest)
	expect(t, e, nil)
	dq.Lease = lease
	afterPublic, e := derivation.DerivePublic(ctx, dq)
	expect(t, e, nil)
	after, e := r.wallets.read(ctx, candidate.Wallet.Ref, false)
	expect(t, e, nil)
	addKEKCanary(t, scan, "new-wallet-kek", next, after.envelope.WrappedWDK)
	if afterPublic != public || before.envelope.DataKeyVersion != after.envelope.DataKeyVersion || !sameHDEnvelope(seedBlob, readAcceptanceBlob(t, store, seedRef)) {
		t.Fatal("password change altered Seed, key generation or derived public key")
	}
	backupAccess, e := NewWalletBackupRuntime(r, init.cipher)
	expect(t, e, nil)
	backups, e := wallet.NewLocalHDBackups(backupAccess, creation, localhd.SeedRecoveryPackageCodec{}, bip39mnemonic.BIP39MnemonicCodec{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	key, e := (localhd.SeedRecoveryPackageCodec{}).GenerateKey(ctx)
	expect(t, e, nil)
	defer key.Destroy()
	addSecretCanary(t, scan, "recovery-key", key)
	bq := walletmodel.LocalHDBackupRequest{Root: dq.Root, BackendID: dq.BackendID, Lease: lease}
	pkg, e := backups.Create(ctx, bq, key)
	expect(t, e, nil)
	identity := walletmodel.LocalHDBackupIdentity{Binding: dq.Root, BackendID: dq.BackendID, Environment: "test", Root: candidate.Root.Root, Encoding: candidate.Root.Encoding, HasPassphrase: true}
	metadata, e := backups.Verify(ctx, pkg, identity, key)
	expect(t, e, nil)
	expect(t, os.WriteFile(filepath.Join(artifacts, "recovery.bin"), pkg.Bytes(), 0600), nil)
	readinessAccess, e := NewBackupReadinessRuntime(r)
	expect(t, e, nil)
	readiness, e := wallet.NewLocalHDBackupReadiness(readinessAccess, backups)
	expect(t, e, nil)
	rq := walletmodel.LocalHDBackupReadyRequest{Backup: bq, CreationID: creationRequest.CreationID, VerificationID: "chapter-acceptance-verify"}
	wrong := testSecret(t, "01234567890123456789012345678901")
	addSecretCanary(t, scan, "wrong-recovery-key", wrong)
	if result, err := readiness.MarkReady(ctx, rq, pkg, wrong); err != domaincore.ErrRecoveryPackageInvalid || !reflect.ValueOf(result).IsZero() {
		t.Fatal("wrong recovery key advanced readiness")
	} else {
		probe(err)
	}
	ready, e := readiness.MarkReady(ctx, rq, pkg, key)
	expect(t, e, nil)
	if ready.Wallet.State != domaincore.WalletBackupReady || ready.Operation.State != domaincore.OperationRunning {
		t.Fatal("readiness implicitly activated the wallet")
	}
	// This is a public fixture for the future audit writer, not a fake receipt.
	audit, e := json.Marshal(struct {
		Event        string
		Verification walletmodel.LocalHDBackupVerification
	}{"local-hd.backup-verified.test-fixture", ready.Verification})
	expect(t, e, nil)
	scan.Check(t, "public audit fixture", audit)
	expect(t, os.WriteFile(filepath.Join(artifacts, "audit.fixture.json"), audit, 0600), nil)
	for _, v := range []any{key, pkg, metadata, ready, bq, rq} {
		probe(v)
	}
	expect(t, r.WalletLocker().Lock(ctx, candidate.Wallet.Ref), nil)
	if err := derivation.DerivePrivateHandle(ctx, dq, func(walletmodel.ChildKeyHandle) error { t.Fatal("locked private operation ran"); return nil }); err == nil {
		t.Fatal("locked lease authorized private derivation")
	} else {
		probe(err)
	}
	_, e = backups.Verify(ctx, pkg, identity, key)
	expect(t, e, nil) // Offline recovery remains independent of the online WDK.
	restored, e := backups.Restore(ctx, walletmodel.LocalHDRestoreRequest{Expected: identity, Target: walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "chapter-acceptance-restore", Lease: ilease, Password: next}}, pkg, key)
	expect(t, e, nil)
	probe(restored)
	if restored.Root.Root != candidate.Root.Root || !sameHDEnvelope(seedBlob, readAcceptanceBlob(t, store, seedRef)) {
		t.Fatal("restore candidate changed identity or overwrote the online Seed")
	}
	snapshot, e := store.Backup(ctx)
	expect(t, e, nil)
	scan.Check(t, "format/error output", output.Bytes())
	expect(t, os.WriteFile(filepath.Join(artifacts, "format.snapshot"), output.Bytes(), 0600), nil)
	expect(t, logFile.Sync(), nil)
	seen := scan.Tree(t, filepath.Dir(opts.Directory.Path))
	for _, name := range []string{"instance/walletd.db", "instance/walletd.db-wal", "instance/walletd.db-shm"} {
		if !seen[name] {
			t.Fatal("missing live storage scan surface: " + name)
		}
	}
	wal, e := os.Stat(filepath.Join(opts.Directory.Path, "walletd.db-wal"))
	expect(t, e, nil)
	if wal.Size() == 0 {
		t.Fatal("canary scan missed populated WAL")
	}
	seen = scan.Tree(t, artifacts)
	for _, name := range []string{"events.log", "format.snapshot", "recovery.bin", "audit.fixture.json", "database-backups/" + string(snapshot) + "/walletd.db"} {
		if !seen[name] {
			t.Fatal("missing artifact scan surface: " + name)
		}
	}
	closeRuntime(t, r)
	runtime.GC()
	for _, raw := range cacheBuffers {
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("cache buffer survived runtime drain")
		}
	}
	expect(t, store.Close(ctx), nil)
	scan.Tree(t, filepath.Dir(opts.Directory.Path)) // Checkpointed DB and temp artifacts.
	store, e = sqlite.Open(ctx, opts)
	expect(t, e, nil)
	r = newRuntime(store)
	_, e = r.Wallets().Open(ctx, lease.Ref, lease)
	if e == nil {
		t.Fatal("restart revived a bearer lease")
	}
	unsealRuntime(t, r, q.Password)
	lease, e = r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, leaseRequest)
	expect(t, e, nil)
	a, e = NewWalletDerivationRuntime(r, init.cipher, localhd.BIP32Deriver{})
	expect(t, e, nil)
	derivation, e = wallet.NewLocalHDDerivation(a, localhd.BIP32Deriver{})
	expect(t, e, nil)
	dq.Lease = lease
	restartedPublic, e := derivation.DerivePublic(ctx, dq)
	expect(t, e, nil)
	if restartedPublic != public {
		t.Fatal("restart/password change lost the original HD root/path")
	}
	creation, e = NewWalletCreationRuntime(r, init.cipher)
	expect(t, e, nil)
	backupAccess, e = NewWalletBackupRuntime(r, init.cipher)
	expect(t, e, nil)
	backups, e = wallet.NewLocalHDBackups(backupAccess, creation, localhd.SeedRecoveryPackageCodec{}, bip39mnemonic.BIP39MnemonicCodec{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	readinessAccess, e = NewBackupReadinessRuntime(r)
	expect(t, e, nil)
	readiness, e = wallet.NewLocalHDBackupReadiness(readinessAccess, backups)
	expect(t, e, nil)
	checkpoint, e := readiness.Inspect(ctx, candidate.Wallet.Ref, rq.VerificationID)
	expect(t, e, nil)
	if checkpoint.Verification != ready.Verification {
		t.Fatal("restart lost verified recovery checkpoint")
	}
	replayed, e := readiness.MarkReady(ctx, rq, pkg, key)
	expect(t, e, nil)
	if !reflect.DeepEqual(replayed, checkpoint) {
		t.Fatal("restart/retry changed a committed verification")
	}
	closeRuntime(t, r)
	expect(t, store.Close(ctx), nil)
	expect(t, logFile.Sync(), nil)
	scan.Tree(t, artifacts)
	scan.Tree(t, filepath.Dir(opts.Directory.Path))
}
