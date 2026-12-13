//go:build linux || darwin

package wallet_test

import (
	"context"
	"crypto/subtle"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"golang.org/x/crypto/argon2"
	"path/filepath"
	"testing"
	"time"
)

const testInstance domaincore.InstanceID = "instance-1"

func expect(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func testSecret(t *testing.T, text string) secretmodel.SecretBytes {
	t.Helper()
	s, e := secretmodel.NewSecretBytes([]byte(text))
	expect(t, e, nil)
	t.Cleanup(s.Destroy)
	return s
}

func walletRef(id string) domaincore.WalletRef {
	return domaincore.WalletRef{InstanceID: testInstance, WalletID: domaincore.WalletID(id)}
}

func runtimeOptions() keyruntime.KeyRuntimeOptions {
	return keyruntime.KeyRuntimeOptions{InstanceID: testInstance, InstanceLimits: secretmodel.DefaultLeaseLimits(), WalletLimits: secretmodel.DefaultLeaseLimits()}
}

func closeRuntime(t *testing.T, r *keyruntime.KeyRuntime) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	expect(t, r.Close(ctx), nil)
}

func unsealRuntime(t *testing.T, r *keyruntime.KeyRuntime, pwd secretmodel.SecretBytes) secretmodel.InstanceUnlockLease {
	t.Helper()
	v, e := r.InstanceLocker().Unseal(context.Background(), testInstance, secretmodel.UnlockRequest{Password: pwd, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}}})
	expect(t, e, nil)
	return v
}

func unlockWallet(t *testing.T, r *keyruntime.KeyRuntime, pwd secretmodel.SecretBytes, ref domaincore.WalletRef) secretmodel.WalletUnlockLease {
	t.Helper()
	v, e := r.WalletLocker().Unlock(context.Background(), ref, secretmodel.UnlockRequest{Password: pwd, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}})
	expect(t, e, nil)
	return v
}

func newCandidateService(t *testing.T, r *keyruntime.KeyRuntime, cipher cryptoports.EnvelopeCipher) (*wallet.LocalHDCandidates, error) {
	t.Helper()
	access, e := keyruntime.NewWalletCreationRuntime(r, cipher)
	if e != nil {
		return nil, e
	}
	return wallet.NewLocalHDCandidates(access, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
}

type hdRuntimeProxy struct {
	wallet.CreationRuntime
	store storageports.UnitOfWork
}

func (p *hdRuntimeProxy) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	return p.store.WithinTransaction(c, fn)
}

type hdGeneratorSwitch struct{ impl walletports.MnemonicGenerator }

func (g *hdGeneratorSwitch) Generate(c context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
	return g.impl.Generate(c)
}

type hdCipherSwitch struct{ impl cryptoports.EnvelopeCipher }

func (c *hdCipherSwitch) Encrypt(ctx context.Context, p secretmodel.SecretBytes, a secretmodel.SecretAAD, k secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	return c.impl.Encrypt(ctx, p, a, k)
}

func (c *hdCipherSwitch) Decrypt(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, k secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	return c.impl.Decrypt(ctx, e, a, k)
}

func serviceStore(t *testing.T) (*sqlite.Store, sqlite.Options) {
	t.Helper()
	root, e := filepath.EvalSymlinks(t.TempDir())
	expect(t, e, nil)
	opts := sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, "instance"), DevelopmentMode: true}}
	s, e := sqlite.Open(context.Background(), opts)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, s.Close(context.Background()), nil) })
	at := time.Date(2026, 10, 9, 0, 0, 0, 1, time.UTC)
	expect(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		p := storagemodel.InstanceMetadata{ID: testInstance, NodeRole: domaincore.RoleLocal, Environment: "test", State: domaincore.InstanceUninitialized, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
		if e := tx.Instances().Create(tx.Context(), p); e != nil {
			return e
		}
		p.State = domaincore.InstanceInitialized
		p.OwnerPublicKeyVersion = 1
		p.Version++
		p.UpdatedAt = at.Add(time.Nanosecond)
		return tx.Instances().CompareAndSet(tx.Context(), 1, p)
	}), nil)
	return s, opts
}

func seedServiceWallet(t *testing.T, s storageports.UnitOfWork, ref domaincore.WalletRef, mode domaincore.WalletMode) {
	t.Helper()
	at := time.Date(2026, 10, 9, 0, 0, 0, 1, time.UTC)
	expect(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		return tx.Wallets().Create(tx.Context(), storagemodel.WalletMetadata{Ref: ref, Mode: mode, State: domaincore.WalletCreatePending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}})
	}), nil)
}

func compareHDPlain(a, b secretmodel.SecretBytes, err error) error {
	if err != nil {
		return err
	}
	return a.Use(func(x []byte) error {
		return b.Use(func(y []byte) error {
			if subtle.ConstantTimeCompare(x, y) != 1 {
				return domaincore.ErrSecretAuthentication
			}
			return nil
		})
	})
}

func readAcceptanceBlob(t *testing.T, s storageports.UnitOfWork, key secretmodel.SecretKey) secretmodel.EncryptedSecretEnvelope {
	t.Helper()
	var blob secretmodel.EncryptedSecretEnvelope
	expect(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var v domaincore.StateVersion
		var e error
		blob, v, e = tx.Secrets().Get(tx.Context(), key)
		if e == nil && v != 1 {
			t.Fatal("unexpected secret version")
		}
		return e
	}), nil)
	return blob
}

func addSecretCanary(t *testing.T, s *canary.Scanner, label string, secret secretmodel.SecretBytes) {
	t.Helper()
	expect(t, secret.Use(func(b []byte) error { s.Add(t, label, b); return nil }), nil)
}

func addKEKCanary(t *testing.T, s *canary.Scanner, label string, pwd secretmodel.SecretBytes, w secretmodel.WrappedKeyMaterial) {
	t.Helper()
	p, e := secretmodel.ParseArgon2idParameters(w.KDFParameters)
	expect(t, e, nil)
	expect(t, pwd.Use(func(b []byte) error {
		k := argon2.IDKey(b, w.Salt, p.Iterations, p.MemoryKiB, p.Parallelism, uint32(p.KeyBytes))
		defer clear(k)
		s.Add(t, label, k)
		return nil
	}), nil)
}

// Observe key input at the injected test protector, rather than reaching into
// runtime's private cache. Production gains no inspection/secret-export API.
type hdObservingRegistry struct {
	inner    cryptoports.KeyProtectorRegistry
	observed *secretmodel.SecretBytes
}

func (r hdObservingRegistry) Get(id string) (cryptoports.KeyProtector, error) {
	p, e := r.inner.Get(id)
	return hdObservingProtector{KeyProtector: p, observed: r.observed}, e
}

type hdObservingProtector struct {
	cryptoports.KeyProtector
	observed *secretmodel.SecretBytes
}

func (p hdObservingProtector) WrapKey(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
	if q.Context.Scope.Kind == secretmodel.ScopeWallet {
		p.observed.Destroy()
		e := k.Use(func(b []byte) error { var e error; *p.observed, e = secretmodel.NewSecretBytes(b); return e })
		if e != nil {
			return secretmodel.WrappedKeyMaterial{}, e
		}
	}
	return p.KeyProtector.WrapKey(c, k, q)
}

type hdFixtureRegistry struct {
	keys map[[32]byte]secretmodel.SecretBytes
}

func newHDFixtureRegistry(t *testing.T) *hdFixtureRegistry {
	r := &hdFixtureRegistry{keys: map[[32]byte]secretmodel.SecretBytes{}}
	t.Cleanup(func() {
		for _, k := range r.keys {
			k.Destroy()
		}
	})
	return r
}

func (r *hdFixtureRegistry) Get(string) (cryptoports.KeyProtector, error) { return r, nil }

func (*hdFixtureRegistry) ProtectorID() string { return secretmodel.ProtectorPassword }

func (*hdFixtureRegistry) Health(context.Context) error { return nil }

func (r *hdFixtureRegistry) WrapKey(_ context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
	var encoded secretmodel.EncodedKeyWrapContext
	var e error
	if q.Context.Scope.Kind == secretmodel.ScopeInstance {
		encoded, e = secretmodel.BuildInstanceKeyWrapContext(q.Context)
	} else {
		encoded, e = secretmodel.BuildWalletKeyWrapContext(q.Context)
	}
	if e != nil {
		return secretmodel.WrappedKeyMaterial{}, e
	}
	hash, e := encoded.Hash()
	if e != nil {
		return secretmodel.WrappedKeyMaterial{}, e
	}
	var clone secretmodel.SecretBytes
	e = k.Use(func(b []byte) error { var e error; clone, e = secretmodel.NewSecretBytes(b); return e })
	if e != nil {
		return secretmodel.WrappedKeyMaterial{}, e
	}
	r.keys[hash].Destroy()
	r.keys[hash] = clone
	params, _ := secretmodel.DefaultArgon2idParameters().MarshalBinary()
	return secretmodel.WrappedKeyMaterial{EnvelopeVersion: 1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: params, Salt: make([]byte, 16), Nonce: make([]byte, 24), Ciphertext: make([]byte, 48), ContextHash: hash}, nil
}

func (r *hdFixtureRegistry) UnwrapKey(_ context.Context, w secretmodel.WrappedKeyMaterial, _ secretmodel.UnwrapKeyRequest) (out secretmodel.SecretBytes, err error) {
	err = r.keys[w.ContextHash].Use(func(b []byte) error { var e error; out, e = secretmodel.NewSecretBytes(b); return e })
	return
}
