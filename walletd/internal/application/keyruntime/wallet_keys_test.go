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
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func walletRef(id string) domaincore.WalletRef {
	return domaincore.WalletRef{InstanceID: testInstance, WalletID: domaincore.WalletID(id)}
}

func seedServiceWallet(t *testing.T, store storageports.UnitOfWork, ref domaincore.WalletRef, mode domaincore.WalletMode) {
	t.Helper()
	at := time.Date(2026, 10, 9, 0, 0, 0, 1, time.UTC)
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		return tx.Wallets().Create(tx.Context(), storagemodel.WalletMetadata{Ref: ref, Mode: mode, State: domaincore.WalletCreatePending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}})
	}), nil)
}

func walletRequest(t *testing.T) secretmodel.WalletKeyProtectionRequest {
	return secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: testSecret(t, "CANARY-wallet-password-not-persisted")}
}

func newWalletService(t *testing.T, store storageports.UnitOfWork) *WalletKeys {
	t.Helper()
	s, err := NewWalletKeyService(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{})
	expect(t, err, nil)
	return s
}

func assertZeroWalletEnvelope(t *testing.T, e secretmodel.WalletKeyEnvelope) {
	t.Helper()
	if e.Ref != (domaincore.WalletRef{}) || e.DataKeyVersion != 0 || e.WrappedWDK.Ciphertext != nil {
		t.Fatal("partial wallet envelope")
	}
}

func walletFixtureProtector() *protectorStub {
	p := fixtureProtector()
	p.wrap = func(_ context.Context, _ secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
		aad, err := secretmodel.BuildWalletKeyWrapContext(r.Context)
		if err != nil {
			return secretmodel.WrappedKeyMaterial{}, err
		}
		hash, err := aad.Hash()
		if err != nil {
			return secretmodel.WrappedKeyMaterial{}, err
		}
		params, _ := secretmodel.DefaultArgon2idParameters().MarshalBinary()
		return secretmodel.WrappedKeyMaterial{EnvelopeVersion: 1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: params, Salt: make([]byte, 16), Nonce: make([]byte, 24), Ciphertext: bytes.Repeat([]byte{2}, 48), ContextHash: hash}, nil
	}
	return p
}

func fastWalletService(t *testing.T, store storageports.UnitOfWork) (*WalletKeys, *protectorStub) {
	s := newWalletService(t, store)
	p := walletFixtureProtector()
	s.protectors = registryStub{p}
	return s, p
}

// Test-only access grant; production has no wallet unlock issuer yet.
type walletTestAccess struct {
	token    secretmodel.WalletUnlockLease
	key      secretmodel.SecretBytes
	data     walletBorrowBinding
	ctx      context.Context
	revoke   context.CancelFunc
	released atomic.Int32
}

type walletTestBorrow struct {
	owner  *walletTestAccess
	closed atomic.Bool
}

func (a *walletTestAccess) borrow(ctx context.Context, l secretmodel.WalletUnlockLease) (walletKeyBorrow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l != a.token || a.ctx.Err() != nil || a.key.Len() == 0 {
		return nil, domaincore.ErrWalletLocked
	}
	return &walletTestBorrow{owner: a}, nil
}

func (b *walletTestBorrow) binding() walletBorrowBinding { return b.owner.data.clone() }

func (b *walletTestBorrow) Context() context.Context { return b.owner.ctx }

func (b *walletTestBorrow) use(ctx context.Context, fn func(secretmodel.SecretBytes) error) error {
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

func (b *walletTestBorrow) release() {
	if b.closed.CompareAndSwap(false, true) {
		b.owner.released.Add(1)
	}
}

func installWalletAccess(t *testing.T, s *WalletKeys, snap walletKeySnapshot, raw secretmodel.SecretBytes) *walletTestAccess {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := secretmodel.WalletUnlockLease{Ref: snap.wallet.Ref, Token: [32]byte{1}}
	a := &walletTestAccess{key: raw, token: l, ctx: ctx, revoke: cancel}
	a.data = walletBorrowBinding{lease: l, data: snap.binding(), walletVersion: snap.wallet.Version, credentialVersion: snap.version, issuedAt: time.Now().Add(-time.Second), expiresAt: time.Now().Add(time.Minute), purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase, secretmodel.PurposeMPCConfig, secretmodel.PurposeRawTransaction}}
	s.access = a
	return a
}

func fastUnlockedWallet(t *testing.T) (*WalletKeys, *walletTestAccess, *protectorStub, secretmodel.WalletKeyProtectionRequest) {
	store, _ := serviceStore(t)
	ref := walletRef("wallet-a")
	seedServiceWallet(t, store, ref, domaincore.WalletLocalHD)
	s, p := fastWalletService(t, store)
	req := walletRequest(t)
	_, err := s.Create(context.Background(), ref, req)
	expect(t, err, nil)
	snap, err := s.read(context.Background(), ref, false)
	expect(t, err, nil)
	a := installWalletAccess(t, s, snap, testSecret(t, "0123456789abcdefghijklmnopqrstuv"))
	return s, a, p, req
}

func changeWalletState(t *testing.T, store storageports.UnitOfWork, ref domaincore.WalletRef, states ...domaincore.WalletState) {
	t.Helper()
	for _, state := range states {
		expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
			w, err := tx.Wallets().Get(tx.Context(), ref)
			if err != nil {
				return err
			}
			expected := w.Version
			w.Version++
			w.UpdatedAt = w.UpdatedAt.Add(time.Nanosecond)
			w.State = state
			return tx.Wallets().CompareAndSet(tx.Context(), expected, w)
		}), nil)
	}
}

func TestWalletKeysRealIndependentWDKsAndReopen(t *testing.T) {
	ctx := context.Background()
	store, opts := serviceStore(t)
	aRef, bRef := walletRef("wallet-a"), walletRef("wallet-b")
	seedServiceWallet(t, store, aRef, domaincore.WalletLocalHD)
	seedServiceWallet(t, store, bRef, domaincore.WalletMPC2of2)
	s := newWalletService(t, store)
	req := walletRequest(t)
	aEnvelope, err := s.Create(ctx, aRef, req)
	expect(t, err, nil)
	bEnvelope, err := s.Create(ctx, bRef, req)
	expect(t, err, nil)
	if aEnvelope.WrappedWDK.ContextHash == bEnvelope.WrappedWDK.ContextHash {
		t.Fatal("wallet binding not separated")
	}
	expect(t, store.Close(ctx), nil)
	store, err = sqlite.Open(ctx, opts)
	expect(t, err, nil)
	defer store.Close(ctx)
	s = newWalletService(t, store)
	aSnap, err := s.read(ctx, aRef, false)
	expect(t, err, nil)
	bSnap, err := s.read(ctx, bRef, false)
	expect(t, err, nil)
	protector := password.PasswordProtector{}
	aKey, err := protector.UnwrapKey(ctx, aSnap.envelope.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: walletWrapContext(aSnap.parent, aRef, 1, req.ProtectorID)})
	expect(t, err, nil)
	defer aKey.Destroy()
	bKey, err := protector.UnwrapKey(ctx, bSnap.envelope.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: walletWrapContext(bSnap.parent, bRef, 1, req.ProtectorID)})
	expect(t, err, nil)
	defer bKey.Destroy()
	expect(t, aKey.Use(func(a []byte) error {
		return bKey.Use(func(b []byte) error {
			if bytes.Equal(a, b) {
				t.Fatal("wallets share WDK")
			}
			return nil
		})
	}), nil)
	// WDK creation does not require, generate, or derive from an instance IDK.
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, _, err := tx.InstanceKeys().Get(tx.Context(), testInstance)
		expect(t, err, domaincore.ErrNotFound)
		return nil
	}), nil)
	a := installWalletAccess(t, s, aSnap, aKey)
	h, err := s.Open(ctx, aRef, a.token)
	expect(t, err, nil)
	defer h.Destroy()
	if h.Ref() != aRef || h.Scope().Kind != secretmodel.ScopeWallet || h.KeyVersion() != 1 {
		t.Fatal("incorrect wallet handle")
	}
	_, err = h.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, domaincore.ErrScopeMismatch)
	aad := secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: h.Scope(), Type: secretmodel.SecretSeed, LogicalKey: "seed"}, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-a", DataKeyVersion: 1, EnvelopeVersion: 1}
	plain := testSecret(t, "CANARY-wallet-secret-not-in-db")
	cipher := envelopecipher.XChaCha20Poly1305{}
	blob, err := cipher.Encrypt(ctx, plain, aad, h)
	expect(t, err, nil)
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blob)
		return err
	}), nil)
	decrypted, err := cipher.Decrypt(ctx, blob, aad, h)
	expect(t, err, nil)
	defer decrypted.Destroy()
	expect(t, decrypted.Use(func(p []byte) error {
		return plain.Use(func(want []byte) error {
			if !bytes.Equal(p, want) {
				t.Fatal("secret mismatch")
			}
			return nil
		})
	}), nil)
	_, err = s.Open(ctx, bRef, a.token)
	expect(t, err, domaincore.ErrScopeMismatch)
	b := installWalletAccess(t, s, bSnap, bKey)
	bh, err := s.Open(ctx, bRef, b.token)
	expect(t, err, nil)
	defer bh.Destroy()
	otherAAD := aad
	otherAAD.Secret.Scope = bh.Scope()
	otherAAD.KeyRef = "key-b"
	_, err = cipher.Decrypt(ctx, blob, otherAAD, bh)
	expect(t, err, domaincore.ErrSecretAuthentication)
	mpcAAD := otherAAD
	mpcAAD.Secret.Type = secretmodel.SecretMPCConfig
	mpcAAD.Secret.LogicalKey = "config"
	mpcAAD.ActiveConfigID = "config-1"
	_, err = cipher.Encrypt(ctx, plain, mpcAAD, bh)
	expect(t, err, nil)
	s.access = a
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		saved, v, err := tx.Secrets().Get(tx.Context(), aad.Secret)
		if err != nil {
			return err
		}
		if v != 1 || !bytes.Equal(saved.Ciphertext, blob.Ciphertext) {
			t.Fatal("read changed secret")
		}
		return nil
	}), nil)
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
		raw, err := os.ReadFile(filepath.Join(opts.Directory.Path, name))
		if os.IsNotExist(err) && strings.HasSuffix(name, "-wal") {
			continue
		}
		expect(t, err, nil)
		for _, secret := range []secretmodel.SecretBytes{aKey, bKey, req.Password, plain} {
			expect(t, secret.Use(func(p []byte) error {
				if bytes.Contains(raw, p) {
					t.Fatal("plaintext canary in storage")
				}
				return nil
			}), nil)
		}
	}
	// Test-only activation proves wallet A's credential CAS does not affect B.
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.WalletKeys().Put(tx.Context(), aRef, &aSnap.version, aEnvelope)
		return err
	}), nil)
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrInvalidLease)
	key, err := bh.Derive(secretmodel.PurposeMPCConfig)
	expect(t, err, nil)
	key.Destroy()
}

func TestWalletCreateFailuresAndCompetingCreate(t *testing.T) {
	for _, mode := range []string{"short", "entropy-error", "wrap-error", "bad-binding", "panic", "cancel", "rollback", "unknown-commit", "competing", "state-change"} {
		t.Run(mode, func(t *testing.T) {
			store, _ := serviceStore(t)
			ref := walletRef("wallet-a")
			seedServiceWallet(t, store, ref, domaincore.WalletLocalHD)
			s, p := fastWalletService(t, store)
			req := walletRequest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var scratch []byte
			var captured secretmodel.SecretBytes
			calls := 0
			s.entropy = entropyFunc(func(raw []byte) (int, error) {
				calls++
				scratch = raw
				for i := range raw {
					raw[i] = 8
				}
				if mode == "short" {
					return 31, nil
				}
				if mode == "entropy-error" {
					return 32, errors.New("CANARY-entropy")
				}
				return 32, nil
			})
			wrap := p.wrap
			p.wrap = func(c context.Context, k secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
				captured = k
				switch mode {
				case "panic":
					panic("wallet panic")
				case "wrap-error":
					return secretmodel.WrappedKeyMaterial{}, errors.New("CANARY-wrap")
				case "competing":
					other, _ := fastWalletService(t, store)
					_, err := other.Create(c, ref, req)
					expect(t, err, nil)
				case "state-change":
					changeWalletState(t, store, ref, domaincore.WalletAborting)
				}
				w, err := wrap(c, k, r)
				if mode == "bad-binding" {
					w.ContextHash = [32]byte{9}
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
						if recover() != "wallet panic" {
							t.Fatal("panic missing")
						}
					}()
				}
				e, err := s.Create(ctx, ref, req)
				assertZeroWalletEnvelope(t, e)
				want := map[string]error{"short": domaincore.ErrEntropyFailure, "entropy-error": domaincore.ErrEntropyFailure, "wrap-error": domaincore.ErrStorageFailure, "bad-binding": domaincore.ErrStorageFailure, "cancel": context.Canceled, "rollback": domaincore.ErrStorageFailure, "unknown-commit": domaincore.ErrCommitUnknown, "competing": domaincore.ErrAlreadyExists, "state-change": domaincore.ErrInvalidTransition}[mode]
				if mode != "panic" {
					expect(t, err, want)
				}
			}()
			if captured.Len() != 0 || !bytes.Equal(scratch, make([]byte, 32)) {
				t.Fatal("temporary WDK retained")
			}
			if req.Password.Len() == 0 {
				t.Fatal("caller password consumed")
			}
			snap, err := s.read(context.Background(), ref, true)
			expect(t, err, nil)
			if mode == "unknown-commit" || mode == "competing" {
				if snap.version != 1 {
					t.Fatal("competing/unknown test not committed")
				}
				_, err = s.Create(context.Background(), ref, req)
				expect(t, err, domaincore.ErrAlreadyExists)
				if calls != 1 {
					t.Fatal("regenerated existing WDK")
				}
			} else if snap.version != 0 {
				t.Fatal("failed Create persisted")
			}
		})
	}
}

func TestWalletLeaseIsolationAndPermissions(t *testing.T) {
	for _, mode := range []string{"token", "ref", "instance", "expired", "future", "credential", "wallet-version", "key-version", "instance-scope", "wrong-wallet-binding", "purpose", "missing-cache"} {
		t.Run(mode, func(t *testing.T) {
			s, a, _, _ := fastUnlockedWallet(t)
			l := a.token
			ref := l.Ref
			switch mode {
			case "token":
				l.Token[0] = 2
			case "ref":
				l.Ref.WalletID = "wallet-b"
			case "instance":
				l.Ref.InstanceID = "instance-2"
			case "expired":
				a.data.expiresAt = time.Now().Add(-time.Second)
			case "future":
				a.data.issuedAt = time.Now().Add(time.Minute)
			case "credential":
				a.data.credentialVersion++
			case "wallet-version":
				a.data.walletVersion++
			case "key-version":
				a.data.data.DataKeyVersion++
			case "instance-scope":
				a.data.data.Scope = secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: testInstance}
			case "wrong-wallet-binding":
				a.data.data.Scope.WalletID = "wallet-b"
			case "purpose":
				a.data.purposes = []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}
			case "missing-cache":
				a.key.Destroy()
			}
			h, err := s.Open(context.Background(), ref, l)
			if err == nil || h != nil {
				t.Fatal("invalid wallet lease accepted")
			}

		})
	}
}

func TestWalletHandleLifetimeAndMetadataInvalidation(t *testing.T) {
	s, a, _, _ := fastUnlockedWallet(t)
	a.data.purposes = []secretmodel.SecretPurpose{secretmodel.PurposeSeed}
	h, err := s.Open(context.Background(), a.token.Ref, a.token)
	expect(t, err, nil)
	_, err = h.Derive(secretmodel.PurposeMPCConfig)
	expect(t, err, domaincore.ErrInvalidLease)
	k, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("handle", "h", h, "lease", a.token)
	if !strings.Contains(log.String(), "REDACTED") || !strings.Contains(fmt.Sprintf("%#v", h), "REDACTED") {
		t.Fatal("missing redaction")
	}
	for _, v := range []any{h, a.token} {
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("JSON allowed")
		}
		if err := gob.NewEncoder(&bytes.Buffer{}).Encode(v); err == nil {
			t.Fatal("gob allowed")
		}
	}
	h.Destroy()
	if k.Len() != 0 || a.key.Len() != 32 || a.released.Load() != 1 {
		t.Fatal("wrong ownership on Destroy")
	}
	h, err = s.Open(context.Background(), a.token.Ref, a.token)
	expect(t, err, nil)
	defer h.Destroy()
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	a.revoke()
	deadline := time.Now().Add(time.Second)
	for key.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if key.Len() != 0 {
		t.Fatal("revoked material retained")
	}
	// A metadata generation change also invalidates the old grant, even after
	// LOCKED -> ACTIVE. A caller cannot revive it just by changing durable state.
	s, a, _, _ = fastUnlockedWallet(t)
	changeWalletState(t, s.store, a.token.Ref, domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive)
	snap, err := s.read(context.Background(), a.token.Ref, false)
	expect(t, err, nil)
	a.data.walletVersion = snap.wallet.Version
	h, err = s.Open(context.Background(), a.token.Ref, a.token)
	expect(t, err, nil)
	defer h.Destroy()
	changeWalletState(t, s.store, a.token.Ref, domaincore.WalletLocked)
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrInvalidLease)
	changeWalletState(t, s.store, a.token.Ref, domaincore.WalletActive)
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrInvalidLease)
}

func TestWalletCreateStateRoleAndInputBoundaries(t *testing.T) {
	store, _ := serviceStoreForRole(t, domaincore.RolePolicy)
	ref := walletRef("policy-wallet")
	seedServiceWallet(t, store, ref, domaincore.WalletMPC2of2)
	s, _ := fastWalletService(t, store)
	req := walletRequest(t)
	e, err := s.Create(context.Background(), ref, req)
	expect(t, err, nil)
	snap, err := s.read(context.Background(), ref, false)
	expect(t, err, nil)
	if snap.binding().NodeRole != domaincore.RolePolicy || e.Ref != ref {
		t.Fatal("policy binding lost")
	}
	s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("invalid input reached entropy"); return 0, nil })
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		ref  domaincore.WalletRef
		req  secretmodel.WalletKeyProtectionRequest
		want error
	}{
		{nil, ref, req, domaincore.ErrInvalidArgument},
		{cancelled, ref, req, context.Canceled},
		{context.Background(), domaincore.WalletRef{InstanceID: testInstance}, req, domaincore.ErrInvalidArgument},
		{context.Background(), domaincore.WalletRef{InstanceID: "other", WalletID: ref.WalletID}, req, domaincore.ErrScopeMismatch},
		{context.Background(), walletRef("missing"), req, domaincore.ErrNotFound},
		{context.Background(), ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: "vault", Password: req.Password}, domaincore.ErrUnsupportedEnvelope},
		{context.Background(), ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword}, domaincore.ErrInvalidArgument},
	} {
		got, err := s.Create(tc.ctx, tc.ref, tc.req)
		expect(t, err, tc.want)
		assertZeroWalletEnvelope(t, got)
	}
	// Existing metadata in a later state with a missing WDK is not a request to
	// silently create a replacement key, which would lose access to old secrets.
	for _, state := range []domaincore.WalletState{domaincore.WalletMaterialStaged, domaincore.WalletAborting} {
		target := walletRef(string(state))
		seedServiceWallet(t, store, target, domaincore.WalletMPC2of2)
		changeWalletState(t, store, target, state)
		got, err := s.Create(context.Background(), target, req)
		expect(t, err, domaincore.ErrInvalidTransition)
		assertZeroWalletEnvelope(t, got)
	}
}

func TestWalletHandleConcurrentDestroy(t *testing.T) {
	s, a, _, _ := fastUnlockedWallet(t)
	h, err := s.Open(context.Background(), a.token.Ref, a.token)
	expect(t, err, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	output := testSecret(t, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	s.deriver = deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
		close(entered)
		<-release
		return output, nil
	})
	done := make(chan error, 1)
	go func() {
		key, err := h.Derive(secretmodel.PurposeSeed)
		if key.Len() != 0 {
			done <- errors.New("partial result")
			return
		}
		done <- err
	}()
	<-entered
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrSecretInUse)
	h.Destroy()
	close(release)
	if err = <-done; err == nil {
		t.Fatal("destroyed handle succeeded")
	}
	if output.Len() != 0 || a.key.Len() != 32 {
		t.Fatal("failed derive cleanup")
	}
}
