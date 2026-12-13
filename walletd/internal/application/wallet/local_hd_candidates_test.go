//go:build linux || darwin

package wallet_test

import (
	"context"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
)

const candidateWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

type hdCandidateFixture struct {
	s           *wallet.LocalHDCandidates
	r           *keyruntime.KeyRuntime
	store       *sqlite.Store
	opts        sqlite.Options
	password    secretmodel.SecretBytes
	lease       secretmodel.InstanceUnlockLease
	runtime     *hdRuntimeProxy
	generator   *hdGeneratorSwitch
	cipher      *hdCipherSwitch
	observedWDK *secretmodel.SecretBytes
}

func newHDCandidateFixture(t *testing.T, real bool) hdCandidateFixture {
	t.Helper()
	store, opts := serviceStore(t)
	var registry cryptoports.KeyProtectorRegistry = password.Registry{}
	if !real {
		registry = newHDFixtureRegistry(t)
	}
	observed := &secretmodel.SecretBytes{}
	registry = hdObservingRegistry{inner: registry, observed: observed}
	t.Cleanup(observed.Destroy)
	r, e := keyruntime.NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, registry, runtimeOptions())
	expect(t, e, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	pwd := testSecret(t, "CANARY-HD-wallet-unlock-password-92a731")
	_, e = r.Instances().Create(context.Background(), testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
	expect(t, e, nil)
	lease := unsealRuntime(t, r, pwd)
	cipher := &hdCipherSwitch{impl: envelopecipher.XChaCha20Poly1305{}}
	access, e := keyruntime.NewWalletCreationRuntime(r, cipher)
	expect(t, e, nil)
	proxy := &hdRuntimeProxy{CreationRuntime: access, store: store}
	generator := &hdGeneratorSwitch{impl: bip39mnemonic.Generator{}}
	service, e := wallet.NewLocalHDCandidates(proxy, generator, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	return hdCandidateFixture{s: service, r: r, store: store, opts: opts, password: pwd, lease: lease, runtime: proxy, generator: generator, cipher: cipher, observedWDK: observed}
}

func (f hdCandidateFixture) req(id string) walletmodel.LocalHDCandidateRequest {
	return walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: domaincore.OperationID(id), Lease: f.lease, Password: f.password}
}

func (f hdCandidateFixture) importWords(t *testing.T, id string, phrase *secretmodel.SecretBytes) (walletmodel.LocalHDCandidate, error) {
	t.Helper()
	return f.s.ImportMnemonic(context.Background(), f.req(id), testSecret(t, candidateWords), phrase)
}

func assertZeroCandidate(t *testing.T, v walletmodel.LocalHDCandidate) {
	t.Helper()
	if v != (walletmodel.LocalHDCandidate{}) {
		t.Fatal("failure exposed partial candidate")
	}
}

func candidateParent(t *testing.T, f hdCandidateFixture) storagemodel.InstanceMetadata {
	t.Helper()
	var p storagemodel.InstanceMetadata
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		p, e = tx.Instances().Get(tx.Context(), testInstance)
		return e
	}), nil)
	return p
}

func candidateSecrets(t *testing.T, f hdCandidateFixture, v walletmodel.LocalHDCandidate) map[secretmodel.SecretType]secretmodel.SecretBytes {
	t.Helper()
	ctx := context.Background()
	lease, e := f.r.WalletLocker().Unlock(ctx, v.Wallet.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase}}})
	expect(t, e, nil)
	h, e := f.r.Wallets().Open(ctx, v.Wallet.Ref, lease)
	expect(t, e, nil)
	defer h.Destroy()
	parent := candidateParent(t, f)
	out := map[secretmodel.SecretType]secretmodel.SecretBytes{}
	for _, typ := range []secretmodel.SecretType{secretmodel.SecretSeed, secretmodel.SecretMnemonic, secretmodel.SecretBIP39Passphrase} {
		if typ == secretmodel.SecretBIP39Passphrase && !v.Root.HasPassphrase {
			continue
		}
		aad, e := v.Root.AAD(parent, typ)
		expect(t, e, nil)
		blob := readAcceptanceBlob(t, f.store, aad.Secret)
		out[typ], e = (envelopecipher.XChaCha20Poly1305{}).Decrypt(ctx, blob, aad, h)
		expect(t, e, nil)
		t.Cleanup(out[typ].Destroy)
	}
	return out
}

func TestHDCandidateRealImportEncryptionRecoveryAndCanaries(t *testing.T) {
	f := newHDCandidateFixture(t, true)
	ctx := context.Background()
	scan := canary.New(t)
	instancePassword := f.password
	words := testSecret(t, candidateWords)
	phrase := testSecret(t, "  CANARY-HD-passphrase-cafe\u0301  c8f2 ")
	material, e := (bip39mnemonic.Importer{}).Import(ctx, words, &phrase)
	expect(t, e, nil)
	defer material.Destroy()
	for label, secret := range map[string]secretmodel.SecretBytes{"words": words, "phrase": phrase, "seed": material.Seed, "password": f.password} {
		addSecretCanary(t, scan, label, secret)
	}
	v, e := f.s.ImportMnemonic(ctx, f.req("import-real"), words, &phrase)
	expect(t, e, nil)
	if v.Wallet.State != domaincore.WalletMaterialStaged || v.Wallet.Version != 2 || !v.Root.HasPassphrase || v.OperationState != domaincore.OperationRunning || v.Root.Validate() != nil {
		t.Fatal("candidate bypassed staging or lost metadata")
	}
	secrets := candidateSecrets(t, f, v)
	expect(t, compareHDPlain(material.Seed, secrets[secretmodel.SecretSeed], nil), nil)
	expect(t, compareHDPlain(*material.Passphrase, secrets[secretmodel.SecretBIP39Passphrase], nil), nil)
	format, ent, e := walletmodel.DecodeLocalHDMnemonicSecret(secrets[secretmodel.SecretMnemonic])
	expect(t, e, nil)
	defer ent.Destroy()
	if format != material.Encoding {
		t.Fatal("encoding was not persisted")
	}
	expect(t, compareHDPlain(material.Entropy, ent, nil), nil)
	codec := bip39mnemonic.BIP39MnemonicCodec{}
	recoveredWords, e := codec.EncodeEntropy(ctx, ent)
	expect(t, e, nil)
	defer recoveredWords.Destroy()
	pass := secrets[secretmodel.SecretBIP39Passphrase]
	recovered, e := codec.DeriveSeed(ctx, recoveredWords, &pass)
	expect(t, e, nil)
	defer recovered.Destroy()
	identity, e := (localhd.RootDeriver{}).RootIdentity(ctx, recovered)
	expect(t, e, nil)
	if identity != v.Root.Root {
		t.Fatal("persisted materials do not rebuild original root")
	}
	// WDK wrapper itself authenticates wallet scope, with an independent key.
	var wrapper secretmodel.WalletKeyEnvelope
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		wrapper, _, e = tx.WalletKeys().Get(tx.Context(), v.Wallet.Ref)
		return e
	}), nil)
	addKEKCanary(t, scan, "wallet-kek", f.password, wrapper.WrappedWDK)
	addSecretCanary(t, scan, "wdk", *f.observedWDK)
	before := wrapper.Clone()
	replay, e := f.s.ImportMnemonic(ctx, f.req("import-real"), words, &phrase)
	expect(t, e, nil)
	if replay != v {
		t.Fatal("retry created another wallet")
	}
	wrong := f.req("import-real")
	wrong.Password = testSecret(t, "wrong-unlock-password")
	zero, e := f.s.ImportMnemonic(ctx, wrong, words, &phrase)
	expect(t, e, domaincore.ErrSecretAuthentication)
	assertZeroCandidate(t, zero)

	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		w, _, e := tx.WalletKeys().Get(tx.Context(), v.Wallet.Ref)
		if e == nil && !reflect.DeepEqual(w, before) {
			t.Fatal("retry rewrapped WDK")
		}
		return e
	}), nil)
	nextPassword := testSecret(t, "CANARY-HD-next-unlock-password-217d")
	addSecretCanary(t, scan, "next-password", nextPassword)
	_, e = f.r.PasswordChanges().ChangeWalletPassword(ctx, v.Wallet.Ref, secretmodel.PasswordChangeRequest{OperationID: "hd-change-password", OldPassword: f.password, NewPassword: nextPassword})
	expect(t, e, nil)
	f.password = nextPassword
	afterChange := candidateSecrets(t, f, v)
	expect(t, compareHDPlain(secrets[secretmodel.SecretSeed], afterChange[secretmodel.SecretSeed], nil), nil)
	expect(t, compareHDPlain(secrets[secretmodel.SecretMnemonic], afterChange[secretmodel.SecretMnemonic], nil), nil)
	expect(t, compareHDPlain(secrets[secretmodel.SecretBIP39Passphrase], afterChange[secretmodel.SecretBIP39Passphrase], nil), nil)
	scan.Check(t, "public result", []byte(fmt.Sprintf("%+v", v)))
	scan.Tree(t, filepath.Dir(f.opts.Directory.Path))
	closeRuntime(t, f.r)
	expect(t, f.store.Close(ctx), nil)
	scan.Tree(t, filepath.Dir(f.opts.Directory.Path))
	reopened, e := sqlite.Open(ctx, f.opts)
	expect(t, e, nil)
	defer reopened.Close(ctx)
	r, e := keyruntime.NewKeyRuntime(reopened, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, e, nil)
	defer closeRuntime(t, r)
	s, e := newCandidateService(t, r, envelopecipher.XChaCha20Poly1305{})
	expect(t, e, nil)
	inspected, e := s.Inspect(ctx, testInstance, "import-real")
	expect(t, e, nil)
	if inspected != v {
		t.Fatal("restart lost candidate")
	}
	q := f.req("import-real")
	q.Lease = unsealRuntime(t, r, instancePassword)
	replayed, e := s.ImportMnemonic(ctx, q, words, &phrase)
	expect(t, e, nil)
	if replayed != v {
		t.Fatal("restart regenerated root")
	}
}

type hdHookCipher struct {
	cryptoports.EnvelopeCipher
	hook func()
}

func (h *hdHookCipher) Encrypt(c context.Context, p secretmodel.SecretBytes, a secretmodel.SecretAAD, k secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	if h.hook != nil {
		fn := h.hook
		h.hook = nil
		fn()
	}
	return h.EnvelopeCipher.Encrypt(c, p, a, k)
}

func TestHDCandidateCompetingImportLosesAtFinalDatabaseConstraint(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	ctx := context.Background()
	other, e := newCandidateService(t, f.r, envelopecipher.XChaCha20Poly1305{})
	expect(t, e, nil)
	var winner walletmodel.LocalHDCandidate
	f.cipher.impl = &hdHookCipher{EnvelopeCipher: envelopecipher.XChaCha20Poly1305{}, hook: func() {
		var err error
		winner, err = other.ImportMnemonic(ctx, f.req("winner"), testSecret(t, candidateWords), nil)
		expect(t, err, nil)
	}}
	zero, e := f.importWords(t, "loser", nil)
	expect(t, e, domaincore.ErrDuplicateRootKey)
	assertZeroCandidate(t, zero)
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		wallets, e := tx.Wallets().List(tx.Context(), storagemodel.WalletQuery{InstanceID: testInstance, Page: storagemodel.PageRequest{Limit: 100}})
		if e != nil {
			return e
		}
		if len(wallets) != 1 || wallets[0].Ref != winner.Wallet.Ref {
			t.Fatal("losing import left a second ledger")
		}
		root, e := tx.LocalHD().FindRoot(tx.Context(), testInstance, winner.Root.Root)
		if e != nil {
			return e
		}
		if root != winner.Root {
			t.Fatal("losing import reassigned root")
		}
		return nil
	}), nil)
}

func TestHDCandidateConcurrentCallsDoNotGenerateTwice(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	f.generator.impl = hdGeneratorFunc(func(c context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
		calls.Add(1)
		close(started)
		<-release
		return (bip39mnemonic.Generator{}).Generate(c)
	})
	type outcome struct {
		v   walletmodel.LocalHDCandidate
		err error
	}
	done := make(chan outcome, 1)
	go func() { v, e := f.s.Create(context.Background(), f.req("same-call")); done <- outcome{v, e} }()
	<-started
	zero, e := f.s.Create(context.Background(), f.req("same-call"))
	expect(t, e, domaincore.ErrTransactionInUse)
	assertZeroCandidate(t, zero)
	close(release)
	first := <-done
	expect(t, first.err, nil)
	retry, e := f.s.Create(context.Background(), f.req("same-call"))
	expect(t, e, nil)
	if retry != first.v || calls.Load() != 1 {
		t.Fatal("concurrent retry generated another seed")
	}
}

func TestHDCandidateGenerateAndDuplicateFullRoot(t *testing.T) {
	f := newHDCandidateFixture(t, true)
	ctx := context.Background()
	generated, e := f.s.Create(ctx, f.req("generate"))
	expect(t, e, nil)
	if generated.Root.HasPassphrase {
		t.Fatal("new wallet has unexpected passphrase")
	}
	secrets := candidateSecrets(t, f, generated)
	scan := canary.New(t)
	for label, secret := range secrets {
		addSecretCanary(t, scan, string(label), secret)
	}
	_, ent, e := walletmodel.DecodeLocalHDMnemonicSecret(secrets[secretmodel.SecretMnemonic])
	expect(t, e, nil)
	defer ent.Destroy()
	addSecretCanary(t, scan, "original-entropy", ent)
	if ent.Len() != 32 {
		t.Fatal("new wallet did not use 256-bit entropy")
	}
	words, e := (bip39mnemonic.BIP39MnemonicCodec{}).EncodeEntropy(ctx, ent)
	expect(t, e, nil)
	defer words.Destroy()
	duplicate, e := f.s.ImportMnemonic(ctx, f.req("same-root-new-id"), words, nil)
	expect(t, e, domaincore.ErrDuplicateRootKey)
	assertZeroCandidate(t, duplicate)
	scan.Tree(t, filepath.Dir(f.opts.Directory.Path))
	phrase := testSecret(t, "different-BIP39-root")
	other, e := f.s.ImportMnemonic(ctx, f.req("other-root"), words, &phrase)
	expect(t, e, nil)
	if other.Root.Root == generated.Root.Root || other.Wallet.Ref == generated.Wallet.Ref {
		t.Fatal("passphrase did not create distinct root")
	}
	a := candidateSecrets(t, f, other)
	parent := candidateParent(t, f)
	wrongAAD, e := other.Root.AAD(parent, secretmodel.SecretSeed)
	expect(t, e, nil)
	blob := readAcceptanceBlob(t, f.store, wrongAAD.Secret)
	lease := unlockWallet(t, f.r, f.password, generated.Wallet.Ref)
	h, e := f.r.Wallets().Open(ctx, generated.Wallet.Ref, lease)
	expect(t, e, nil)
	defer h.Destroy()
	_, e = (envelopecipher.XChaCha20Poly1305{}).Decrypt(ctx, blob, wrongAAD, h)
	expect(t, e, domaincore.ErrScopeMismatch)
	correctAAD, e := generated.Root.AAD(parent, secretmodel.SecretSeed)
	expect(t, e, nil)
	correctBlob := readAcceptanceBlob(t, f.store, correctAAD.Secret)
	for _, field := range []string{"key-ref", "environment", "version"} {
		changed := correctAAD
		switch field {
		case "key-ref":
			changed.KeyRef = "another-key"
		case "environment":
			changed.Environment = "other-env"
		case "version":
			changed.DataKeyVersion++
		}
		out, err := (envelopecipher.XChaCha20Poly1305{}).Decrypt(ctx, correctBlob, changed, h)
		if err == nil || out.Len() != 0 {
			out.Destroy()
			t.Fatal("wrong binding released plaintext")
		}
	}
	expect(t, compareHDPlain(a[secretmodel.SecretSeed], secrets[secretmodel.SecretSeed], nil), domaincore.ErrSecretAuthentication)
	// Same creation ID cannot be repurposed with another kind/input root.
	_, e = f.s.ImportMnemonic(ctx, f.req("generate"), words, nil)
	expect(t, e, domaincore.ErrIdempotencyConflict)
	_, e = f.s.ImportMnemonic(ctx, f.req("other-root"), words, nil)
	expect(t, e, domaincore.ErrIdempotencyConflict)
}

func TestHDCandidateRejectsUnindexedLegacyWallet(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	seedServiceWallet(t, f.store, walletRef("legacy-unindexed"), domaincore.WalletLocalHD)
	zero, err := f.s.Create(context.Background(), f.req("do-not-adopt"))
	expect(t, err, domaincore.ErrStorageFailure)
	assertZeroCandidate(t, zero)
	_, err = f.s.Inspect(context.Background(), testInstance, "do-not-adopt")
	expect(t, err, domaincore.ErrNotFound)
}

type hdGeneratorFunc func(context.Context) (walletmodel.GeneratedMnemonicMaterial, error)

func (f hdGeneratorFunc) Generate(c context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
	return f(c)
}

func TestHDCandidateIncompleteReservationNeverRegenerates(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	var calls atomic.Int32
	f.generator.impl = hdGeneratorFunc(func(context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
		calls.Add(1)
		panic("synthetic crash before durable secret")
	})
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected synthetic crash")
			}
		}()
		_, _ = f.s.Create(context.Background(), f.req("crashed"))
	}()
	v, e := f.s.Inspect(context.Background(), testInstance, "crashed")
	expect(t, e, nil)
	if v.OperationState != domaincore.OperationRunning || v.Wallet.Ref.WalletID != "" {
		t.Fatal("incomplete claim exposed wallet")
	}
	zero, e := f.s.Create(context.Background(), f.req("crashed"))
	expect(t, e, domaincore.ErrWalletCreationUncertain)
	assertZeroCandidate(t, zero)
	if calls.Load() != 1 {
		t.Fatal("crash retry regenerated seed")
	}
}

func TestHDCandidateKnownFailureAndInstanceSeal(t *testing.T) {
	for _, mode := range []string{"entropy", "cancel", "seal", "bad-generator", "short-generated-entropy"} {
		t.Run(mode, func(t *testing.T) {
			f := newHDCandidateFixture(t, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var captured walletmodel.GeneratedMnemonicMaterial
			f.generator.impl = hdGeneratorFunc(func(c context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
				if mode == "entropy" {
					return walletmodel.GeneratedMnemonicMaterial{}, domaincore.ErrEntropyFailure
				}
				var e error
				captured, e = (bip39mnemonic.Generator{}).Generate(c)
				if e != nil {
					return captured, e
				}
				if mode == "cancel" {
					cancel()
				}
				if mode == "seal" {
					go func() { _ = f.r.InstanceLocker().Seal(context.Background(), testInstance) }()
					<-c.Done()
				}
				if mode == "bad-generator" {
					captured.Seed.Destroy()
				}
				if mode == "short-generated-entropy" {
					captured.Entropy.Destroy()
					captured.Entropy, e = secretmodel.NewSecretBytes(make([]byte, 16))
					if e != nil {
						return captured, e
					}
				}
				return captured, nil
			})
			zero, e := f.s.Create(ctx, f.req(mode))
			if e == nil {
				t.Fatal("fault succeeded")
			}
			assertZeroCandidate(t, zero)
			for _, secret := range []secretmodel.SecretBytes{captured.Entropy, captured.Mnemonic, captured.Seed} {
				if secret.Len() != 0 {
					t.Fatal("owned material survived failure")
				}
			}
			v, e := f.s.Inspect(context.Background(), testInstance, domaincore.OperationID(mode))
			expect(t, e, nil)
			if v.OperationState != domaincore.OperationFailed {
				t.Fatal("known failure was not retained")
			}
			if mode != "seal" {
				_, e = f.s.Create(context.Background(), f.req(mode))
				expect(t, e, domaincore.ErrInvalidTransition)
			}
		})
	}
}

func TestHDCandidateZeroValueAndBadRequest(t *testing.T) {
	var empty wallet.LocalHDCandidates
	var nilService *wallet.LocalHDCandidates
	for _, s := range []*wallet.LocalHDCandidates{&empty, nilService} {
		v, e := s.Create(context.Background(), walletmodel.LocalHDCandidateRequest{})
		expect(t, e, domaincore.ErrInvalidArgument)
		assertZeroCandidate(t, v)
	}
	f := newHDCandidateFixture(t, false)
	q := f.req("invalid")
	q.Lease.InstanceID = "another-instance"
	v, e := f.s.Create(context.Background(), q)
	expect(t, e, domaincore.ErrInvalidArgument)
	assertZeroCandidate(t, v)
	v, e = f.s.Create(nil, f.req("nil-context"))
	expect(t, e, domaincore.ErrInvalidArgument)
	assertZeroCandidate(t, v)
}

// Faults target the FINAL atomic transaction, after reservation and crypto.
type hdCommitFault struct {
	storageports.UnitOfWork
	stage     string
	committed bool
}

func (f hdCommitFault) WithinTransaction(ctx context.Context, fn func(storageports.TxPorts) error) error {
	written := false
	e := f.UnitOfWork.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := fn(tx); e != nil {
			return e
		}
		v, e := tx.LocalHD().GetReservation(tx.Context(), testInstance, "uncertain")
		if errors.Is(e, domaincore.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		_, e = tx.LocalHD().GetRoot(tx.Context(), v.Binding.Ref)
		if f.stage == "claim" || e == nil {
			written = true
			if !f.committed {
				return domaincore.ErrCommitUnknown
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	if written {
		return domaincore.ErrCommitUnknown
	}
	return nil
}

func TestHDCandidateUnknownCommitReconcilesSameCreation(t *testing.T) {
	for _, stage := range []string{"claim", "final"} {
		for _, committed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", stage, committed), func(t *testing.T) {
				f := newHDCandidateFixture(t, false)
				var calls atomic.Int32
				f.generator.impl = hdGeneratorFunc(func(c context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
					calls.Add(1)
					return (bip39mnemonic.Generator{}).Generate(c)
				})
				f.runtime.store = hdCommitFault{UnitOfWork: f.store, stage: stage, committed: committed}
				zero, e := f.s.Create(context.Background(), f.req("uncertain"))
				expect(t, e, domaincore.ErrCommitUnknown)
				assertZeroCandidate(t, zero)
				f.runtime.store = f.store
				v, e := f.s.Inspect(context.Background(), testInstance, "uncertain")
				if stage == "claim" && !committed {
					expect(t, e, domaincore.ErrNotFound)
					if calls.Load() != 0 {
						t.Fatal("generated before known claim commit")
					}
					return
				}
				expect(t, e, nil)
				if stage == "final" && committed {
					if v.OperationState != domaincore.OperationRunning || v.Root.Validate() != nil {
						t.Fatal("lost committed checkpoint")
					}
					r, e := f.s.Create(context.Background(), f.req("uncertain"))
					expect(t, e, nil)
					if r != v {
						t.Fatal("unknown commit produced another root")
					}
				} else {
					_, e = f.s.Create(context.Background(), f.req("uncertain"))
					expect(t, e, domaincore.ErrWalletCreationUncertain)
				}
				want := int32(1)
				if stage == "claim" {
					want = 0
				}
				if calls.Load() != want {
					t.Fatal("unknown commit regenerated material")
				}
			})
		}
	}
}

type hdWriteFaultTx struct {
	storageports.TxPorts
	failAt int
	count  *int
}

func (t hdWriteFaultTx) Secrets() storageports.SecretBlobStore {
	return hdBlobFault{SecretBlobStore: t.TxPorts.Secrets(), failAt: t.failAt, count: t.count}
}

type hdBlobFault struct {
	storageports.SecretBlobStore
	failAt int
	count  *int
}

func (b hdBlobFault) Put(c context.Context, k secretmodel.SecretKey, v *domaincore.StateVersion, e secretmodel.EncryptedSecretEnvelope) (domaincore.StateVersion, error) {
	*b.count++
	if *b.count == b.failAt {
		return 0, domaincore.ErrStorageFailure
	}
	return b.SecretBlobStore.Put(c, k, v, e)
}

type hdWriteFault struct {
	storageports.UnitOfWork
	failAt int
}

func (f hdWriteFault) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	count := 0
	return f.UnitOfWork.WithinTransaction(c, func(tx storageports.TxPorts) error {
		return fn(hdWriteFaultTx{TxPorts: tx, failAt: f.failAt, count: &count})
	})
}

func TestHDCandidatePartialWritesRollback(t *testing.T) {
	for _, failAt := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			f := newHDCandidateFixture(t, false)
			f.runtime.store = hdWriteFault{UnitOfWork: f.store, failAt: failAt}
			phrase := testSecret(t, "CANARY-rollback-phrase")
			zero, e := f.importWords(t, "rollback", &phrase)
			expect(t, e, domaincore.ErrStorageFailure)
			assertZeroCandidate(t, zero)
			f.runtime.store = f.store
			v, e := f.s.Inspect(context.Background(), testInstance, "rollback")
			expect(t, e, nil)
			if v.OperationState != domaincore.OperationFailed {
				t.Fatal("lost failed operation")
			}
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				_, e := tx.Wallets().Get(tx.Context(), v.Creation.Binding.Ref)
				expect(t, e, domaincore.ErrNotFound)
				_, _, e = tx.WalletKeys().Get(tx.Context(), v.Creation.Binding.Ref)
				expect(t, e, domaincore.ErrNotFound)
				_, e = tx.LocalHD().GetRoot(tx.Context(), v.Creation.Binding.Ref)
				expect(t, e, domaincore.ErrNotFound)
				return nil
			}), nil)
		})
	}
}
