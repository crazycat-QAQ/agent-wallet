//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testInstance domaincore.InstanceID = "instance-1"

func expect(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v want %v", err, want)
	}
}

func testSecret(t *testing.T, s string) secretmodel.SecretBytes {
	t.Helper()
	b, err := secretmodel.NewSecretBytes([]byte(s))
	expect(t, err, nil)
	t.Cleanup(b.Destroy)
	return b
}

func serviceStore(t *testing.T) (*sqlite.Store, sqlite.Options) {
	return serviceStoreForRole(t, domaincore.RoleLocal)
}

func serviceStoreForRole(t *testing.T, role domaincore.NodeRole) (*sqlite.Store, sqlite.Options) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	opts := sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, "instance"), DevelopmentMode: true}}
	s, err := sqlite.Open(context.Background(), opts)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, s.Close(context.Background()), nil) })
	at := time.Date(2026, 10, 9, 0, 0, 0, 1, time.UTC)
	expect(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		i := storagemodel.InstanceMetadata{ID: testInstance, NodeRole: role, Environment: "test", State: domaincore.InstanceUninitialized, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
		if err := tx.Instances().Create(tx.Context(), i); err != nil {
			return err
		}
		i.State = domaincore.InstanceInitialized
		i.OwnerPublicKeyVersion = 1
		i.Version = 2
		i.UpdatedAt = at.Add(time.Nanosecond)
		return tx.Instances().CompareAndSet(tx.Context(), 1, i)
	}), nil)
	return s, opts
}

func newService(t *testing.T, store storageports.UnitOfWork) *InstanceKeys {
	t.Helper()
	s, err := NewInstanceKeyService(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{})
	expect(t, err, nil)
	return s
}

func request(t *testing.T) secretmodel.InstanceKeyProtectionRequest {
	return secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: testSecret(t, "CANARY-instance-password-never-persist")}
}

func assertZeroEnvelope(t *testing.T, e secretmodel.InstanceKeyEnvelope) {
	t.Helper()
	if e.InstanceID != "" || e.WrappedIDK.Ciphertext != nil || e.DataKeyVersion != 0 {
		t.Fatal("partial envelope on failure")
	}
}

// Only test files can populate this private access seam. Tests emulate the
// authenticated cache and independent borrows; no such issuer ships in production.
type testAccess struct {
	token    secretmodel.InstanceUnlockLease
	key      secretmodel.SecretBytes
	data     instanceBorrowBinding
	ctx      context.Context
	revoke   context.CancelFunc
	released atomic.Int32
}

type testBorrow struct {
	owner  *testAccess
	closed atomic.Bool
}

func (a *testAccess) borrow(ctx context.Context, l secretmodel.InstanceUnlockLease) (instanceKeyBorrow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l != a.token || a.ctx.Err() != nil || a.key.Len() == 0 {
		return nil, domaincore.ErrInstanceSealed
	}
	return &testBorrow{owner: a}, nil
}

func (b *testBorrow) binding() instanceBorrowBinding { return b.owner.data.clone() }

func (b *testBorrow) Context() context.Context { return b.owner.ctx }

func (b *testBorrow) use(ctx context.Context, fn func(secretmodel.SecretBytes) error) error {
	if b.closed.Load() || b.owner.ctx.Err() != nil {
		return domaincore.ErrInvalidLease
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := fn(b.owner.key)
	if b.closed.Load() || b.owner.ctx.Err() != nil {
		return domaincore.ErrInvalidLease
	}
	return err
}

func (b *testBorrow) release() {
	if b.closed.CompareAndSwap(false, true) {
		b.owner.released.Add(1)
	}
}

func installTestAccess(t *testing.T, s *InstanceKeys, e secretmodel.InstanceKeyEnvelope, req secretmodel.InstanceKeyProtectionRequest) *testAccess {
	t.Helper()
	snap, err := s.read(context.Background(), testInstance, false)
	expect(t, err, nil)
	raw, err := (password.PasswordProtector{}).UnwrapKey(context.Background(), e.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(snap.parent, e.DataKeyVersion, req.ProtectorID)})
	expect(t, err, nil)
	t.Cleanup(raw.Destroy)
	return installRawTestAccess(t, s, snap, raw)
}

func installRawTestAccess(t *testing.T, s *InstanceKeys, snap instanceKeySnapshot, key secretmodel.SecretBytes) *testAccess {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	lease := secretmodel.InstanceUnlockLease{InstanceID: testInstance, Token: [32]byte{1}}
	a := &testAccess{key: key, token: lease, ctx: ctx, revoke: cancel}
	a.data = instanceBorrowBinding{lease: lease, data: snap.binding(), credentialVersion: snap.version, issuedAt: time.Now().Add(-time.Second), expiresAt: time.Now().Add(time.Minute), purposes: []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit, secretmodel.PurposeMTLS, secretmodel.PurposeInstanceAuthentication}}
	s.access = a
	return a
}

func TestInstanceKeysRealCreateOpenAndReopen(t *testing.T) {
	store, opts := serviceStore(t)
	s := newService(t, store)
	req := request(t)
	ctx := context.Background()
	e, err := s.Create(ctx, testInstance, req)
	expect(t, err, nil)
	if e.InstanceID != testInstance || e.DataKeyVersion != 1 {
		t.Fatal("wrong IDK scope/version")
	}
	duplicate, err := s.Create(ctx, testInstance, req)
	expect(t, err, domaincore.ErrAlreadyExists)
	assertZeroEnvelope(t, duplicate)
	lease := secretmodel.InstanceUnlockLease{InstanceID: testInstance, Token: [32]byte{1}}
	h, err := s.Open(ctx, testInstance, lease)
	expect(t, err, domaincore.ErrInstanceSealed)
	if h != nil {
		t.Fatal("default factory unlocked")
	}
	expect(t, store.Close(ctx), nil)
	store, err = sqlite.Open(ctx, opts)
	expect(t, err, nil)
	defer store.Close(ctx)
	s = newService(t, store)
	a := installTestAccess(t, s, e, req)
	h, err = s.Open(ctx, testInstance, a.token)
	expect(t, err, nil)
	defer h.Destroy()
	if h.InstanceID() != testInstance || h.Scope().Kind != secretmodel.ScopeInstance || h.KeyVersion() != 1 {
		t.Fatal("wrong handle")
	}
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrScopeMismatch)
	first, err := h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, nil)
	second, err := h.Derive(secretmodel.PurposeMTLS)
	expect(t, err, nil)
	expect(t, first.Use(func(x []byte) error {
		return second.Use(func(y []byte) error {
			if bytes.Equal(x, y) {
				t.Fatal("purposes not separated")
			}
			return nil
		})
	}), nil)
	first.Destroy()
	second.Destroy()
	plain := testSecret(t, "CANARY-device-secret-not-in-database")
	aad := secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: h.Scope(), Type: secretmodel.SecretDeviceAudit, LogicalKey: "device-1"}, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, EnvelopeVersion: 1}
	blob, err := (envelopecipher.XChaCha20Poly1305{}).Encrypt(ctx, plain, aad, h)
	expect(t, err, nil)
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blob)
		return err
	}), nil)
	// A credential-version change invalidates an existing handle.
	expected := domaincore.StateVersion(1)
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.InstanceKeys().Put(tx.Context(), testInstance, &expected, e)
		return err
	}), nil)
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, domaincore.ErrInvalidLease)
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
		data, err := os.ReadFile(filepath.Join(opts.Directory.Path, name))
		if os.IsNotExist(err) && strings.HasSuffix(name, "-wal") {
			continue
		}
		expect(t, err, nil)
		for _, secret := range []secretmodel.SecretBytes{req.Password, a.key, plain} {
			expect(t, secret.Use(func(raw []byte) error {
				if bytes.Contains(data, raw) {
					t.Fatal("plaintext persisted")
				}
				return nil
			}), nil)
		}
	}
}

// Fast crypto/storage fault tests deliberately inject through constructor seams;
// production bootstrap never accepts these implementations.
type entropyFunc func([]byte) (int, error)

func (f entropyFunc) Read(b []byte) (int, error) { return f(b) }

type protectorStub struct {
	wrap   func(context.Context, secretmodel.SecretBytes, secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error)
	unwrap func(context.Context, secretmodel.WrappedKeyMaterial, secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error)
}

func (*protectorStub) ProtectorID() string { return secretmodel.ProtectorPassword }

func (*protectorStub) Health(context.Context) error { return nil }

func (p *protectorStub) WrapKey(ctx context.Context, k secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
	return p.wrap(ctx, k, r)
}

func (p *protectorStub) UnwrapKey(ctx context.Context, w secretmodel.WrappedKeyMaterial, r secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
	return p.unwrap(ctx, w, r)
}

type registryStub struct{ p cryptoports.KeyProtector }

func (r registryStub) Get(string) (cryptoports.KeyProtector, error) { return r.p, nil }

func fixtureProtector() *protectorStub {
	return &protectorStub{wrap: func(_ context.Context, _ secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
		aad, err := secretmodel.BuildInstanceKeyWrapContext(r.Context)
		if err != nil {
			return secretmodel.WrappedKeyMaterial{}, err
		}
		hash, err := aad.Hash()
		if err != nil {
			return secretmodel.WrappedKeyMaterial{}, err
		}
		params, _ := secretmodel.DefaultArgon2idParameters().MarshalBinary()
		return secretmodel.WrappedKeyMaterial{EnvelopeVersion: 1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: params, Salt: make([]byte, 16), Nonce: make([]byte, 24), Ciphertext: bytes.Repeat([]byte{1}, 48), ContextHash: hash}, nil
	}}
}

func fastService(t *testing.T, store storageports.UnitOfWork) (*InstanceKeys, *protectorStub) {
	t.Helper()
	s := newService(t, store)
	p := fixtureProtector()
	s.protectors = registryStub{p}
	return s, p
}

type uowFunc func(context.Context, func(storageports.TxPorts) error) error

func (f uowFunc) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	return f(c, fn)
}

func TestInstanceCreateFailureCleanupAndNoOverwrite(t *testing.T) {
	for _, mode := range []string{"short", "entropy-error", "wrap-error", "invalid-wrapper", "cancel", "panic", "rollback", "unknown-commit"} {
		t.Run(mode, func(t *testing.T) {
			store, _ := serviceStore(t)
			s, p := fastService(t, store)
			req := request(t)
			var raw []byte
			var captured secretmodel.SecretBytes
			calls := 0
			s.entropy = entropyFunc(func(b []byte) (int, error) {
				calls++
				raw = b
				for i := range b {
					b[i] = 9
				}
				if mode == "short" {
					return 31, nil
				}
				if mode == "entropy-error" {
					return 32, errors.New("CANARY-error")
				}
				return len(b), nil
			})
			original := p.wrap
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p.wrap = func(c context.Context, k secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
				captured = k
				if mode == "wrap-error" {
					return secretmodel.WrappedKeyMaterial{}, errors.New("CANARY-error")
				}
				if mode == "panic" {
					panic("test panic")
				}
				w, err := original(c, k, r)
				if mode == "invalid-wrapper" {
					w.ContextHash = [32]byte{8}
				}
				if mode == "cancel" {
					cancel()
				}
				return w, err
			}
			txCalls := 0
			s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
				txCalls++
				if txCalls == 2 && mode == "rollback" {
					return store.WithinTransaction(c, func(tx storageports.TxPorts) error {
						if err := fn(tx); err != nil {
							return err
						}
						return errors.New("CANARY-rollback")
					})
				}
				err := store.WithinTransaction(c, fn)
				if txCalls == 2 && mode == "unknown-commit" && err == nil {
					return domaincore.ErrCommitUnknown
				}
				return err
			})
			func() {
				if mode == "panic" {
					defer func() {
						if recover() != "test panic" {
							t.Fatal("panic missing")
						}
					}()
				}
				e, err := s.Create(ctx, testInstance, req)
				assertZeroEnvelope(t, e)
				want := map[string]error{"short": domaincore.ErrEntropyFailure, "entropy-error": domaincore.ErrEntropyFailure, "wrap-error": domaincore.ErrStorageFailure, "invalid-wrapper": domaincore.ErrStorageFailure, "cancel": context.Canceled, "rollback": domaincore.ErrStorageFailure, "unknown-commit": domaincore.ErrCommitUnknown}[mode]
				if mode != "panic" {
					expect(t, err, want)
				}
			}()
			if !bytes.Equal(raw, make([]byte, 32)) || captured.Len() != 0 {
				t.Fatal("temporary IDK not cleared")
			}
			if req.Password.Len() == 0 {
				t.Fatal("service consumed caller password")
			}
			snap, err := s.read(context.Background(), testInstance, true)
			expect(t, err, nil)
			if mode == "unknown-commit" {
				if snap.version != 1 {
					t.Fatal("test did not simulate committed unknown")
				}
				e, err := s.Create(context.Background(), testInstance, req)
				expect(t, err, domaincore.ErrAlreadyExists)
				assertZeroEnvelope(t, e)
				if calls != 1 {
					t.Fatal("regenerated IDK after unknown commit")
				}
			} else if snap.version != 0 {
				t.Fatal("failure persisted IDK")
			}
		})
	}
}

func fastUnlocked(t *testing.T) (*InstanceKeys, *testAccess, *protectorStub, secretmodel.InstanceKeyProtectionRequest) {
	store, _ := serviceStore(t)
	s, p := fastService(t, store)
	req := request(t)
	_, err := s.Create(context.Background(), testInstance, req)
	expect(t, err, nil)
	snap, err := s.read(context.Background(), testInstance, false)
	expect(t, err, nil)
	a := installRawTestAccess(t, s, snap, testSecret(t, "0123456789abcdefghijklmnopqrstuv"))
	return s, a, p, req
}

func TestInstanceHandlePermissionsDestructionAndRedaction(t *testing.T) {
	s, a, _, _ := fastUnlocked(t)
	ctx := context.Background()
	a.data.purposes = []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}
	h, err := s.Open(ctx, testInstance, a.token)
	expect(t, err, nil)
	_, err = h.Derive(secretmodel.PurposeMTLS)
	expect(t, err, domaincore.ErrInvalidLease)
	k, err := h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, nil)
	formatted := fmt.Sprintf("%v %+v %#v", h, h, h)
	if strings.Contains(formatted, "012345") || !strings.Contains(formatted, "REDACTED") {
		t.Fatal("handle formatting leaked")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "handle", h, "lease", a.token)
	if !strings.Contains(logs.String(), "REDACTED") {
		t.Fatal("handle log not redacted")
	}
	for _, value := range []any{h, a.token} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("JSON allowed")
		}
		if err := gob.NewEncoder(&bytes.Buffer{}).Encode(value); err == nil {
			t.Fatal("gob allowed")
		}
	}
	h.Destroy()
	h.Destroy()
	if k.Len() != 0 || a.key.Len() != 32 || a.released.Load() != 1 {
		t.Fatal("destroy did not clear borrow only")
	}
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, domaincore.ErrSecretDestroyed)
	h, err = s.Open(ctx, testInstance, a.token)
	expect(t, err, nil)
	defer h.Destroy()
	// Outstanding result bound; destroying results frees capacity.
	keys := make([]secretmodel.SecretBytes, 0, maxOutstandingPurposeKeys)
	for i := 0; i < maxOutstandingPurposeKeys; i++ {
		k, err := h.Derive(secretmodel.PurposeDeviceAudit)
		expect(t, err, nil)
		keys = append(keys, k)
	}
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, domaincore.ErrSecretInUse)
	keys[0].Destroy()
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, nil)
	a.revoke()
	deadline := time.Now().Add(time.Second)
	for keys[1].Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if keys[1].Len() != 0 {
		t.Fatal("revocation retained derived key")
	}
}

type deriveFunc func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error)

func (f deriveFunc) Derive(k secretmodel.SecretBytes, c secretmodel.DataKeyContext, p secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
	return f(k, c, p)
}

func TestInstanceHandleDestroyDuringDeriveAndConcurrentUse(t *testing.T) {
	s, a, _, _ := fastUnlocked(t)
	h, err := s.Open(context.Background(), testInstance, a.token)
	expect(t, err, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	temp := testSecret(t, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	s.deriver = deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
		close(entered)
		<-release
		return temp, nil
	})
	var wg sync.WaitGroup
	wg.Add(1)
	done := make(chan error, 1)
	go func() {
		defer wg.Done()
		key, err := h.Derive(secretmodel.PurposeDeviceAudit)
		if key.Len() != 0 {
			done <- errors.New("partial result")
			return
		}
		done <- err
	}()
	<-entered
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, domaincore.ErrSecretInUse)
	h.Destroy()
	close(release)
	wg.Wait()
	if err = <-done; err == nil {
		t.Fatal("destroyed derivation succeeded")
	}
	if temp.Len() != 0 || a.key.Len() != 32 {
		t.Fatal("bad key ownership after race")
	}
}

func TestInstanceCreateRejectsInputsBeforeEntropy(t *testing.T) {
	store, _ := serviceStore(t)
	s, _ := fastService(t, store)
	req := request(t)
	s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("invalid input reached entropy"); return 0, nil })
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		id   domaincore.InstanceID
		req  secretmodel.InstanceKeyProtectionRequest
		want error
	}{
		{nil, testInstance, req, domaincore.ErrInvalidArgument},
		{cancelled, testInstance, req, context.Canceled},
		{context.Background(), "", req, domaincore.ErrInvalidArgument},
		{context.Background(), "other-instance", req, domaincore.ErrScopeMismatch},
		{context.Background(), testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: "vault", Password: req.Password}, domaincore.ErrUnsupportedEnvelope},
		{context.Background(), testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword}, domaincore.ErrInvalidArgument},
	} {
		e, err := s.Create(tc.ctx, tc.id, tc.req)
		expect(t, err, tc.want)
		assertZeroEnvelope(t, e)
	}
}

func TestInstanceHandleCancellationExpiryAndDeriverFailure(t *testing.T) {
	for _, mode := range []string{"cancel", "expire", "error", "length", "panic", "cache-loss"} {
		t.Run(mode, func(t *testing.T) {
			s, a, _, _ := fastUnlocked(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h, err := s.Open(ctx, testInstance, a.token)
			expect(t, err, nil)
			defer h.Destroy()
			material := testSecret(t, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
			if mode == "length" {
				material = testSecret(t, "x")
			}
			s.deriver = deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
				switch mode {
				case "error":
					return material, errors.New("CANARY-derive-failure")
				case "panic":
					panic("derive panic")
				}
				return material, nil
			})
			switch mode {
			case "cancel":
				cancel()
			case "expire":
				s.now = func() time.Time { return a.data.expiresAt }
			case "cache-loss":
				a.key.Destroy()
			}
			if mode == "panic" {
				func() {
					defer func() {
						if recover() != "derive panic" {
							t.Fatal("expected panic")
						}
					}()
					_, _ = h.Derive(secretmodel.PurposeDeviceAudit)
				}()
				_, err = h.Derive(secretmodel.PurposeDeviceAudit)
				expect(t, err, domaincore.ErrSecretDestroyed)
				return
			}
			got, err := h.Derive(secretmodel.PurposeDeviceAudit)
			if err == nil || got.Len() != 0 || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("failed derive exposed result/error")
			}
			if (mode == "error" || mode == "length") && material.Len() != 0 {
				t.Fatal("failed derived result retained")
			}
		})
	}
}

func TestInstanceLeaseRejections(t *testing.T) {
	for _, mode := range []string{"forged", "wrong-instance", "expired", "future", "credential", "data-version", "wallet-scope", "purpose", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, a, _, _ := fastUnlocked(t)
			l := a.token
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "forged":
				l.Token[0] = 2
			case "wrong-instance":
				l.InstanceID = "instance-2"
			case "expired":
				a.data.expiresAt = time.Now().Add(-time.Second)
			case "future":
				a.data.issuedAt = time.Now().Add(time.Minute)
			case "credential":
				a.data.credentialVersion++
			case "data-version":
				a.data.data.DataKeyVersion++
			case "wallet-scope":
				a.data.data.Scope.Kind = secretmodel.ScopeWallet
				a.data.data.Scope.WalletID = "wallet-1"
			case "purpose":
				a.data.purposes = []secretmodel.SecretPurpose{secretmodel.PurposeSeed}
			case "cancel":
				cancel()
			}
			h, err := s.Open(ctx, testInstance, l)
			if err == nil || h != nil {
				t.Fatal("invalid lease accepted")
			}
		})
	}
}
