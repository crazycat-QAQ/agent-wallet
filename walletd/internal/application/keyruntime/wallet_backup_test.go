//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type backupFixture struct {
	r             *KeyRuntime
	store         storageports.UnitOfWork
	password      secretmodel.SecretBytes
	instanceLease secretmodel.InstanceUnlockLease
	request       walletmodel.LocalHDBackupRequest
	identity      walletmodel.LocalHDBackupIdentity
	candidate     walletmodel.LocalHDCandidate
	access        wallet.BackupRuntime
	creation      wallet.CreationRuntime
	service       *wallet.LocalHDBackups
	key           secretmodel.SecretBytes
}

func newBackupFixture(t *testing.T, hasPhrase bool) backupFixture {
	t.Helper()
	r, store, req, _ := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
	ctx := context.Background()
	ilease := unsealRuntime(t, r, req.Password)
	creation, e := NewWalletCreationRuntime(r, r.identity.cipher)
	expect(t, e, nil)
	service, e := wallet.NewLocalHDCandidates(creation, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	var phrase *secretmodel.SecretBytes
	if hasPhrase {
		p := testSecret(t, "  ＴＲＥＺＯＲ  ")
		phrase = &p
	}
	request := walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "backup-creation", Lease: ilease, Password: req.Password}
	var candidate walletmodel.LocalHDCandidate
	if hasPhrase {
		candidate, e = service.ImportMnemonic(ctx, request, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), phrase)
	} else {
		// Cover real 256-bit/24-word new wallets as well as 128-bit imports.
		candidate, e = service.Create(ctx, request)
	}
	expect(t, e, nil)
	lease, e := r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, secretmodel.UnlockRequest{Password: req.Password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase}}})
	expect(t, e, nil)
	access, e := NewWalletBackupRuntime(r, r.identity.cipher)
	expect(t, e, nil)
	backups, e := wallet.NewLocalHDBackups(access, creation, localhd.SeedRecoveryPackageCodec{}, bip39mnemonic.BIP39MnemonicCodec{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	key, e := (localhd.SeedRecoveryPackageCodec{}).GenerateKey(ctx)
	expect(t, e, nil)
	t.Cleanup(key.Destroy)
	var environment string
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		parent, e := tx.Instances().Get(tx.Context(), testInstance)
		environment = parent.Environment
		return e
	}), nil)
	identity := walletmodel.LocalHDBackupIdentity{Binding: candidate.Root.Creation.Binding, Environment: environment, BackendID: walletmodel.LocalHDBackendID, Root: candidate.Root.Root, Encoding: candidate.Root.Encoding, HasPassphrase: candidate.Root.HasPassphrase}
	return backupFixture{r: r, store: store, password: req.Password, instanceLease: ilease, request: walletmodel.LocalHDBackupRequest{Root: identity.Binding, BackendID: walletmodel.LocalHDBackendID, Lease: lease}, identity: identity, candidate: candidate, access: access, creation: creation, service: backups, key: key}
}

func TestRecoveryBackupVerifyAndEncryptedCandidateRoundTrip(t *testing.T) {
	for _, phrase := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "normalized-phrase"}[phrase], func(t *testing.T) {
			f := newBackupFixture(t, phrase)
			ctx := context.Background()
			pkg, e := f.service.Create(ctx, f.request, f.key)
			expect(t, e, nil)
			// Verification/restoration must work without the original cached WDK.
			expect(t, f.r.WalletLocker().Lock(ctx, f.request.Root.Ref), nil)
			metadata, e := f.service.Verify(ctx, pkg, f.identity, f.key)
			expect(t, e, nil)
			if metadata.Identity != f.identity || pkg.Len() == 0 {
				t.Fatal("incorrect backup identity")
			}
			newPassword := testSecret(t, "new-wallet-password-for-restored-candidate")
			request := walletmodel.LocalHDRestoreRequest{Expected: f.identity, Target: walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "restore-1", Lease: f.instanceLease, Password: newPassword}}
			candidate, e := f.service.Restore(ctx, request, pkg, f.key)
			expect(t, e, nil)
			if candidate.Validate() != nil || candidate.Source != metadata || candidate.Root.Creation.Binding != f.identity.Binding || candidate.Root.Root != f.identity.Root || candidate.PackageHash != pkg.Hash() {
				t.Fatal("restore ownership changed")
			}
			p, e := selectKeyProtector(f.r.wallets.protectors, secretmodel.ProtectorPassword, newPassword)
			expect(t, e, nil)
			wdk, e := p.UnwrapKey(ctx, candidate.WalletKey.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: newPassword, Context: walletWrapContext(candidate.Parent, candidate.WalletKey.Ref, 1, secretmodel.ProtectorPassword)})
			expect(t, e, nil)
			defer wdk.Destroy()
			binding := secretmodel.DataKeyContext{Scope: walletScope(candidate.WalletKey.Ref), Environment: candidate.Parent.Environment, NodeRole: candidate.Parent.NodeRole, DataKeyVersion: 1}
			handle := newPurposeHandle(ctx, ctx, time.Now().Add(time.Minute), binding, []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase}, func(p secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
				var e error
				*out, e = f.r.wallets.deriver.Derive(wdk, binding, p)
				return e
			}, func() {})
			defer handle.Destroy()
			seed, e := f.r.identity.cipher.Decrypt(ctx, candidate.Secrets[0].Envelope, candidate.Secrets[0].AAD, handle)
			expect(t, e, nil)
			defer seed.Destroy()
			identity, e := (localhd.RootDeriver{}).RootIdentity(ctx, seed)
			expect(t, e, nil)
			if identity != f.identity.Root {
				t.Fatal("restored ciphertext reconstructs another root")
			}
			if phrase {
				plain, e := f.r.identity.cipher.Decrypt(ctx, candidate.Secrets[2].Envelope, candidate.Secrets[2].AAD, handle)
				expect(t, e, nil)
				defer plain.Destroy()
				expect(t, plain.Use(func(raw []byte) error {
					if string(raw) != "  TREZOR  " {
						t.Fatal("passphrase normalization/whitespace lost")
					}
					return nil
				}), nil)
			}
			// Restore is a fresh encrypted preparation; neither root, wrapper nor
			// any existing Active/candidate secret is overwritten or activated.
			expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
				root, e := tx.LocalHD().GetRoot(tx.Context(), f.request.Root.Ref)
				if e != nil {
					return e
				}
				if root != f.candidate.Root {
					t.Fatal("restore overwrote original root")
				}
				w, e := tx.Wallets().Get(tx.Context(), f.request.Root.Ref)
				if e != nil {
					return e
				}
				if w.State != domaincore.WalletMaterialStaged {
					t.Fatal("restore activated wallet")
				}
				old, version, e := tx.WalletKeys().Get(tx.Context(), w.Ref)
				if e != nil {
					return e
				}
				if version != 1 || wrapperFingerprint(old.WrappedWDK, 1) == wrapperFingerprint(candidate.WalletKey.WrappedWDK, 1) {
					t.Fatal("WDK was reused or old wrapper changed")
				}
				_, e = tx.Operations().Get(tx.Context(), domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: "restore-1"})
				if e != domaincore.ErrNotFound {
					t.Fatal("restore implicitly persisted/activated workflow", e)
				}
				return nil
			}), nil)
			// Original password still protects original storage; new password is
			// used only for the candidate's independent WDK wrapper.
			_, e = f.r.WalletLocker().Unlock(ctx, f.request.Root.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}})
			expect(t, e, nil)
		})
	}
}

func TestRecoveryVerifyRejectsDecryptableButInconsistentMaterial(t *testing.T) {
	f := newBackupFixture(t, true)
	ctx := context.Background()
	expect(t, f.access.WithBackupMaterial(ctx, f.request, func(c context.Context, i walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial) error {
		for _, mode := range []string{"seed", "entropy", "root", "chain", "phrase"} {
			bad := m
			expected := i
			switch mode {
			case "seed":
				bad.Seed = testSecret(t, string(bytes.Repeat([]byte{8}, 64)))
			case "entropy":
				bad.Entropy = testSecret(t, string(bytes.Repeat([]byte{8}, 16)))
			case "root":
				expected.Root.PublicKey[1] ^= 1
			case "chain":
				expected.Root.ChainCode[0] ^= 1
			case "phrase":
				p := testSecret(t, "TREZOR")
				bad.Passphrase = &p
			}
			pkg, e := (localhd.SeedRecoveryPackageCodec{}).Seal(c, expected, bad, f.key)
			if e != nil {
				return e
			}
			if metadata, e := f.service.Verify(c, pkg, expected, f.key); e == nil || metadata.Version != 0 {
				t.Fatal("decryptable inconsistent material verified", mode)
			}
		}
		return nil
	}), nil)
}

type backupDecryptCounter struct {
	cryptoports.EnvelopeCipher
	calls int
}

func (c *backupDecryptCounter) Decrypt(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	c.calls++
	return c.EnvelopeCipher.Decrypt(ctx, e, a, h)
}

func TestRecoveryRequiresActualLeaseAndAllSecretPurposes(t *testing.T) {
	f := newBackupFixture(t, true)
	cipher := &backupDecryptCounter{EnvelopeCipher: f.r.identity.cipher}
	access, e := NewWalletBackupRuntime(f.r, cipher)
	expect(t, e, nil)
	use := func(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial) error {
		t.Fatal("unauthorized backup material callback")
		return nil
	}
	bad := f.request
	bad.Lease.Token[0] ^= 1
	if e := access.WithBackupMaterial(context.Background(), bad, use); e == nil {
		t.Fatal("forged lease worked")
	}
	bad = f.request
	bad.Root.KeyRef = "wrong-key"
	if e := access.WithBackupMaterial(context.Background(), bad, use); e == nil {
		t.Fatal("wrong root worked")
	}
	for _, purposes := range [][]secretmodel.SecretPurpose{{secretmodel.PurposeSeed}, {secretmodel.PurposeSeed, secretmodel.PurposeMnemonic}} {
		lease, e := f.r.WalletLocker().Unlock(context.Background(), f.request.Root.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Purposes: purposes}})
		expect(t, e, nil)
		bad = f.request
		bad.Lease = lease
		if e := access.WithBackupMaterial(context.Background(), bad, use); e != domaincore.ErrInvalidLease {
			t.Fatal("missing export purpose accepted", e)
		}
	}
	if cipher.calls != 0 {
		t.Fatal("unauthorized backup decrypted secrets")
	}
}

func TestRecoveryBackupLockWaitsForOwnedPlaintextToDrain(t *testing.T) {
	f := newBackupFixture(t, true)
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	var retained walletmodel.ImportedMnemonicMaterial
	go func() {
		done <- f.access.WithBackupMaterial(context.Background(), f.request, func(c context.Context, _ walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial) error {
			retained = m
			close(entered)
			<-resume
			return c.Err()
		})
	}()
	<-entered
	lockCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	e := f.r.WalletLocker().Lock(lockCtx, f.request.Root.Ref)
	cancel()
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("lock returned before backup cleanup", e)
	}
	if retained.Seed.Len() != 64 {
		t.Fatal("runtime released secret ownership while callback active")
	}
	close(resume)
	if e := <-done; e == nil {
		t.Fatal("late backup succeeded after wallet lock")
	}
	for _, done := range []<-chan struct{}{retained.Seed.Cleared(), retained.Entropy.Cleared(), retained.Passphrase.Cleared()} {
		awaitApprovedClear(t, done)
	}
	f.r.cache.mu.Lock()
	borrows, inflight := f.r.cache.borrows, f.r.cache.inflight
	f.r.cache.mu.Unlock()
	if borrows != 0 || inflight != 0 {
		t.Fatal("backup leaked runtime ownership")
	}
}

func TestRecoveryRuntimeDrainsRetainedActiveSecretUse(t *testing.T) {
	f := newBackupFixture(t, false)
	entered, resume := make(chan struct{}), make(chan struct{})
	done, used := make(chan error, 1), make(chan error, 1)
	go func() {
		done <- f.access.WithBackupMaterial(context.Background(), f.request, func(_ context.Context, _ walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial) error {
			go func() { used <- m.Seed.Use(func([]byte) error { close(entered); <-resume; return nil }) }()
			<-entered
			return nil // Deliberately broken consumer retains an active Use.
		})
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err := f.r.WalletLocker().Lock(ctx, f.request.Root.Ref)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("runtime dropped ownership before active plaintext was erased", err)
	}
	select {
	case <-done:
		t.Fatal("backup returned with active plaintext")
	default:
	}
	close(resume)
	<-used
	<-done
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	expect(t, f.r.WalletLocker().Lock(ctx, f.request.Root.Ref), nil)
}
