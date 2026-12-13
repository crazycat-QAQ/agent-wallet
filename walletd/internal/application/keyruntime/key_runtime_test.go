//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func runtimeOptions() KeyRuntimeOptions {
	return KeyRuntimeOptions{InstanceID: testInstance, InstanceLimits: secretmodel.DefaultLeaseLimits(), WalletLimits: secretmodel.DefaultLeaseLimits()}
}

func unlockRequest(pwd secretmodel.SecretBytes, kind secretmodel.SecretScopeKind) secretmodel.UnlockRequest {
	purpose := secretmodel.PurposeDeviceAudit
	if kind == secretmodel.ScopeWallet {
		purpose = secretmodel.PurposeSeed
	}
	return secretmodel.UnlockRequest{Password: pwd, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{purpose}}}
}

func closeRuntime(t *testing.T, r *KeyRuntime) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	expect(t, r.Close(ctx), nil)
}

func runtimeFixture(t *testing.T, real bool) (*KeyRuntime, *protectorStub, secretmodel.SecretBytes) {
	r, p, k, _ := runtimeFixtureAt(t, real)
	return r, p, k
}

func runtimeFixtureAt(t *testing.T, real bool) (*KeyRuntime, *protectorStub, secretmodel.SecretBytes, string) {
	t.Helper()
	store, opts := serviceStore(t)
	seedServiceWallet(t, store, walletRef("a"), domaincore.WalletLocalHD)
	seedServiceWallet(t, store, walletRef("b"), domaincore.WalletLocalHD)
	var registry cryptoports.KeyProtectorRegistry = password.Registry{}
	var stub *protectorStub
	if !real {
		i, w := fixtureProtector(), walletFixtureProtector()
		stub = &protectorStub{}
		stub.wrap = func(ctx context.Context, key secretmodel.SecretBytes, req secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
			if req.Context.Scope.Kind == secretmodel.ScopeInstance {
				return i.wrap(ctx, key, req)
			}
			return w.wrap(ctx, key, req)
		}
		stub.unwrap = func(ctx context.Context, _ secretmodel.WrappedKeyMaterial, req secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
			if err := ctx.Err(); err != nil {
				return secretmodel.SecretBytes{}, err
			}
			value := byte(1)
			if req.Context.Scope.Kind == secretmodel.ScopeWallet {
				value = 2
			}
			return secretmodel.NewSecretBytes(bytes.Repeat([]byte{value}, secretmodel.DataKeyBytes))
		}
		registry = registryStub{stub}
	}
	r, err := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, registry, runtimeOptions())
	expect(t, err, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	pwd := testSecret(t, "CANARY-unlock-password-never-cached")
	_, err = r.Instances().Create(context.Background(), testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
	expect(t, err, nil)
	for _, ref := range []domaincore.WalletRef{walletRef("a"), walletRef("b")} {
		_, err = r.Wallets().Create(context.Background(), ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
		expect(t, err, nil)
	}
	return r, stub, pwd, opts.Directory.Path
}

func unsealRuntime(t *testing.T, r *KeyRuntime, pwd secretmodel.SecretBytes) secretmodel.InstanceUnlockLease {
	t.Helper()
	l, err := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(pwd, secretmodel.ScopeInstance))
	expect(t, err, nil)
	return l
}

func unlockWallet(t *testing.T, r *KeyRuntime, pwd secretmodel.SecretBytes, ref domaincore.WalletRef) secretmodel.WalletUnlockLease {
	t.Helper()
	l, err := r.WalletLocker().Unlock(context.Background(), ref, unlockRequest(pwd, secretmodel.ScopeWallet))
	expect(t, err, nil)
	return l
}

func TestRuntimeRealUnlockUseLockAndRestart(t *testing.T) {
	r, _, pwd, directory := runtimeFixtureAt(t, true)
	ctx := context.Background()
	rootReq := unlockRequest(pwd, secretmodel.ScopeInstance)
	status, err := r.InstanceLocker().Status(ctx, testInstance)
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("started unsealed")
	}
	_, err = r.WalletLocker().Unlock(ctx, walletRef("a"), unlockRequest(pwd, secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrInstanceSealed)
	root, err := r.InstanceLocker().Unseal(ctx, testInstance, rootReq)
	expect(t, err, nil)
	status, err = r.WalletLocker().Status(ctx, walletRef("a"))
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("instance unlocked wallets")
	}
	a := unlockWallet(t, r, pwd, walletRef("a"))
	b := unlockWallet(t, r, pwd, walletRef("b"))
	ih, err := r.Instances().Open(ctx, testInstance, root)
	expect(t, err, nil)
	ik, err := ih.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, nil)
	ih.Destroy()
	if ik.Len() != 0 {
		t.Fatal("instance handle cleanup")
	}
	h, err := r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, nil)
	aad := secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: h.Scope(), Type: secretmodel.SecretSeed, LogicalKey: "seed"}, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-a", DataKeyVersion: 1, EnvelopeVersion: 1}
	plain := testSecret(t, "CANARY-runtime-secret")
	cipher := envelopecipher.XChaCha20Poly1305{}
	blob, err := cipher.Encrypt(ctx, plain, aad, h)
	expect(t, err, nil)
	expect(t, r.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blob)
		return err
	}), nil)
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
		data, e := os.ReadFile(filepath.Join(directory, name))
		if os.IsNotExist(e) && name != localfs.DatabaseFileName {
			continue
		}
		expect(t, e, nil)
		rootCache, _ := r.cache.current(instanceScope(testInstance))
		walletCache, _ := r.cache.current(walletScope(a.Ref))
		for _, secret := range []secretmodel.SecretBytes{pwd, plain, rootCache.key, walletCache.key} {
			expect(t, secret.Use(func(raw []byte) error {
				if bytes.Contains(data, raw) {
					t.Fatal("runtime plaintext persisted")
				}
				return nil
			}), nil)
		}
	}
	h.Destroy()
	h, err = r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, nil)
	result, err := cipher.Decrypt(ctx, blob, aad, h)
	expect(t, err, nil)
	result.Destroy()
	derived, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	// Wrong password must preserve existing A grant and B's independent grant.
	wrong := unlockRequest(testSecret(t, "wrong-password"), secretmodel.ScopeWallet)
	bad, err := r.WalletLocker().Unlock(ctx, a.Ref, wrong)
	expect(t, err, domaincore.ErrSecretAuthentication)
	if bad != (secretmodel.WalletUnlockLease{}) {
		t.Fatal("failed unlock returned token")
	}
	k, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	k.Destroy()
	// Capture owned buffers only in tests; lock must revoke and zero them.
	entry, err := r.cache.current(walletScope(a.Ref))
	expect(t, err, nil)
	cached := entry.key
	expect(t, r.WalletLocker().Lock(ctx, a.Ref), nil)
	if derived.Len() != 0 || cached.Len() != 0 {
		t.Fatal("Lock returned before material cleanup")
	}
	_, err = r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, domaincore.ErrWalletLocked)
	bh, err := r.Wallets().Open(ctx, b.Ref, b)
	expect(t, err, nil)
	bk, err := bh.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	if bk.Len() != 0 {
		t.Fatal("Seal retained wallet material")
	}
	status, err = r.WalletLocker().Status(ctx, b.Ref)
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("Seal left wallet unlocked")
	}
	_, err = r.Instances().Open(ctx, testInstance, root)
	expect(t, err, domaincore.ErrInstanceSealed)
	root = unsealRuntime(t, r, pwd)
	a = unlockWallet(t, r, pwd, a.Ref)
	h, err = r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, nil)
	k, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	// A fresh runtime over the same database starts sealed. Leases are not rows.
	closeRuntime(t, r)
	if k.Len() != 0 {
		t.Fatal("Close returned before derived cleanup")
	}
	restarted, err := NewKeyRuntime(r.instances.store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, err, nil)
	defer closeRuntime(t, restarted)
	_, err = restarted.Instances().Open(ctx, testInstance, root)
	expect(t, err, domaincore.ErrInstanceSealed)
	_, err = restarted.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, domaincore.ErrInstanceSealed)
	_, err = r.Instances().Create(ctx, testInstance, secretmodel.InstanceKeyProtectionRequest{})
	expect(t, err, domaincore.ErrKeyRuntimeClosed)
}

func TestRuntimeBorrowDoesNotReunwrapOrConsumePassword(t *testing.T) {
	r, p, pwd := runtimeFixture(t, false)
	original := p.unwrap
	var count atomic.Int32
	p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
		count.Add(1)
		return original(c, w, q)
	}
	root := unsealRuntime(t, r, pwd)
	a := unlockWallet(t, r, pwd, walletRef("a"))
	if pwd.Len() == 0 {
		t.Fatal("caller credential consumed")
	}
	pwd.Destroy()
	for i := 0; i < 3; i++ {
		h, err := r.Instances().Open(context.Background(), testInstance, root)
		expect(t, err, nil)
		k, err := h.Derive(secretmodel.PurposeDeviceAudit)
		expect(t, err, nil)
		h.Destroy()
		if k.Len() != 0 {
			t.Fatal("IDK derivation retained")
		}
		wh, err := r.Wallets().Open(context.Background(), a.Ref, a)
		expect(t, err, nil)
		wk, err := wh.Derive(secretmodel.PurposeSeed)
		expect(t, err, nil)
		wh.Destroy()
		if wk.Len() != 0 {
			t.Fatal("WDK derivation retained")
		}
	}
	if count.Load() != 2 {
		t.Fatal("Open/Derive unwrapped again")
	}
	forged := a
	forged.Token[0] ^= 1
	_, err := r.Wallets().Open(context.Background(), a.Ref, forged)
	expect(t, err, domaincore.ErrWalletLocked)
	_, err = r.Wallets().Open(context.Background(), walletRef("b"), a)
	expect(t, err, domaincore.ErrScopeMismatch)
}

func TestRuntimeExpiryAndReplacement(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	ctx := context.Background()
	q := unlockRequest(pwd, secretmodel.ScopeInstance)
	q.Policy.Duration = 2 * time.Second
	root, err := r.InstanceLocker().Unseal(ctx, testInstance, q)
	expect(t, err, nil)
	a := unlockWallet(t, r, pwd, walletRef("a"))
	rs, err := r.InstanceLocker().Status(ctx, testInstance)
	expect(t, err, nil)
	ws, err := r.WalletLocker().Status(ctx, a.Ref)
	expect(t, err, nil)
	if ws.ExpiresAt.After(rs.ExpiresAt) {
		t.Fatal("wallet lease outlives root")
	}
	h, err := r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, nil)
	k, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	e, _ := r.cache.current(walletScope(a.Ref))
	rootEntry, _ := r.cache.current(instanceScope(testInstance))
	deadline := time.After(5 * time.Second)
	select {
	case <-rootEntry.ctx.Done():
	case <-deadline:
		t.Fatal("expiry timer did not run")
	}
	select {
	case <-e.done:
	case <-deadline:
		t.Fatal("expired borrow did not drain")
	}
	if k.Len() != 0 || e.key.Len() != 0 || rootEntry.key.Len() != 0 {
		t.Fatal("expiry retained material")
	}
	_, err = r.Instances().Open(ctx, testInstance, root)
	expect(t, err, domaincore.ErrInstanceSealed)
	root = unsealRuntime(t, r, pwd)
	a = unlockWallet(t, r, pwd, a.Ref)
	old, _ := r.cache.current(walletScope(a.Ref))
	oldKey := old.key
	fresh := unlockWallet(t, r, pwd, a.Ref)
	if a.Token == fresh.Token || oldKey.Len() != 0 {
		t.Fatal("replacement reused grant/material")
	}
	_, err = r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, domaincore.ErrWalletLocked)
	_ = unsealRuntime(t, r, pwd)
	_, err = r.Instances().Open(ctx, testInstance, root)
	expect(t, err, domaincore.ErrInstanceSealed)
	_, err = r.Wallets().Open(ctx, a.Ref, fresh)
	expect(t, err, domaincore.ErrWalletLocked)
}

func TestInstanceReauthenticationCrossesPriorLeaseExpiry(t *testing.T) {
	for _, action := range []string{"expiry", "expiry-then-seal"} {
		t.Run(action, func(t *testing.T) {
			r, protector, pwd := runtimeFixture(t, false)
			defer closeRuntime(t, r)
			ctx := t.Context()
			old := unsealRuntime(t, r, pwd)
			wallet := unlockWallet(t, r, pwd, walletRef("a"))
			entry, err := r.cache.current(instanceScope(testInstance))
			expect(t, err, nil)
			pendingWallet, err := r.cache.begin(ctx, walletScope(walletRef("b")))
			expect(t, err, nil)
			defer r.cache.finish(pendingWallet)

			unwrap := protector.unwrap
			protector.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				// Expire the old grant while the new password is being verified.
				r.cache.mu.Lock()
				entry.expires = time.Now()
				r.cache.mu.Unlock()
				status, err := r.InstanceLocker().Status(ctx, testInstance)
				expect(t, err, nil)
				if status.Unlocked || entry.key.Len() != 0 || pendingWallet.ctx.Err() == nil {
					t.Fatal("old instance material or dependent wallet unlock survived expiry")
				}
				if action == "expiry-then-seal" {
					expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
				}
				return unwrap(c, w, q)
			}
			fresh, err := r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(pwd, secretmodel.ScopeInstance))
			if action == "expiry-then-seal" {
				expect(t, err, context.Canceled)
				if fresh != (secretmodel.InstanceUnlockLease{}) {
					t.Fatal("explicit seal allowed a new instance lease")
				}
			} else {
				expect(t, err, nil)
				if fresh.Token == old.Token {
					t.Fatal("instance reauthentication reused the expired token")
				}
				h, err := r.Instances().Open(ctx, testInstance, fresh)
				expect(t, err, nil)
				h.Destroy()
			}
			_, err = r.Instances().Open(ctx, testInstance, old)
			expect(t, err, domaincore.ErrInstanceSealed)
			_, err = r.Wallets().Open(ctx, wallet.Ref, wallet)
			if action == "expiry-then-seal" {
				expect(t, err, domaincore.ErrInstanceSealed)
			} else {
				expect(t, err, domaincore.ErrWalletLocked)
			}
		})
	}
}

func TestWalletRenewalCrossesPriorLeaseExpiry(t *testing.T) {
	r, protector, pwd := runtimeFixture(t, false)
	defer closeRuntime(t, r)
	unsealRuntime(t, r, pwd)
	ref := walletRef("a")
	request := unlockRequest(pwd, secretmodel.ScopeWallet)
	request.Policy.Duration = 2 * time.Second
	old, err := r.WalletLocker().Unlock(t.Context(), ref, request)
	expect(t, err, nil)
	entry, err := r.cache.current(walletScope(ref))
	expect(t, err, nil)
	if entry == nil {
		t.Fatal("prior lease already expired")
	}
	priorHandle, err := r.Wallets().Open(t.Context(), ref, old)
	expect(t, err, nil)
	defer priorHandle.Destroy()
	priorKey, err := priorHandle.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	unwrap := protector.unwrap
	// Finish authenticating the new request after the old lease and its handles are revoked.
	protector.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
		select {
		case <-entry.done:
		case <-c.Done():
			return secretmodel.SecretBytes{}, c.Err()
		}
		return unwrap(c, w, q)
	}
	request.Policy.Duration = 10 * time.Second
	fresh, err := r.WalletLocker().Unlock(t.Context(), ref, request)
	expect(t, err, nil)
	if fresh.Token == old.Token || entry.key.Len() != 0 || priorKey.Len() != 0 {
		t.Fatal("expired grant or original material survived")
	}
	_, err = r.Wallets().Open(t.Context(), ref, old)
	expect(t, err, domaincore.ErrWalletLocked)
	h, err := r.Wallets().Open(t.Context(), ref, fresh)
	expect(t, err, nil)
	defer h.Destroy()
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	defer key.Destroy()
	if key.Len() != secretmodel.DataKeyBytes {
		t.Fatal("new lease failed to derive the wallet key")
	}
}

func TestRuntimeUnlockCannotResurrectAfterLockOrClose(t *testing.T) {
	for _, action := range []string{"lock", "seal", "close", "cancel"} {
		t.Run(action, func(t *testing.T) {
			r, p, pwd := runtimeFixture(t, false)
			unsealRuntime(t, r, pwd)
			entered, release := make(chan struct{}), make(chan struct{})
			var material secretmodel.SecretBytes
			p.unwrap = func(context.Context, secretmodel.WrappedKeyMaterial, secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				close(entered)
				<-release
				material, _ = secretmodel.NewSecretBytes(bytes.Repeat([]byte{3}, 32))
				return material, nil // deliberately ignores ctx
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				l, err := r.WalletLocker().Unlock(ctx, walletRef("a"), unlockRequest(pwd, secretmodel.ScopeWallet))
				if l != (secretmodel.WalletUnlockLease{}) {
					done <- errors.New("resurrected lease")
					return
				}
				done <- err
			}()
			<-entered
			switch action {
			case "lock":
				expect(t, r.WalletLocker().Lock(context.Background(), walletRef("a")), nil)
			case "seal":
				expect(t, r.InstanceLocker().Seal(context.Background(), testInstance), nil)
			case "close":
				short, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
				expect(t, r.Close(short), context.DeadlineExceeded)
				stop()
			case "cancel":
				cancel()
			}
			close(release)
			if err := <-done; err == nil {
				t.Fatal("canceled attempt published")
			}
			if material.Len() != 0 {
				t.Fatal("late unwrap material not cleared")
			}
			e, err := r.cache.current(walletScope(walletRef("a")))
			if action == "close" {
				expect(t, err, domaincore.ErrKeyRuntimeClosed)
			} else {
				expect(t, err, nil)
				if e != nil {
					t.Fatal("late cache publication")
				}
			}
		})
	}
}

func TestRuntimePublicationFailureAndTokenFailure(t *testing.T) {
	for _, failure := range []string{"entropy", "short", "zero", "publication", "metadata"} {
		t.Run(failure, func(t *testing.T) {
			r, p, pwd := runtimeFixture(t, false)
			unsealRuntime(t, r, pwd)
			original := p.unwrap
			var material secretmodel.SecretBytes
			p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				var err error
				material, err = original(c, w, q)
				if failure == "metadata" {
					changeWalletState(t, r.wallets.store, walletRef("a"), domaincore.WalletAborting)
				}
				return material, err
			}
			if failure == "entropy" || failure == "short" || failure == "zero" {
				r.wallets.entropy = entropyFunc(func(b []byte) (int, error) {
					if failure == "zero" {
						clear(b)
						return len(b), nil
					}
					b[0] = 1
					if failure == "short" {
						return 1, nil
					}
					return 0, errors.New("CANARY-entropy")
				})
			}
			if failure == "publication" {
				store := r.wallets.store
				r.wallets.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
					err := store.WithinTransaction(c, fn)
					e, _ := r.cache.current(walletScope(walletRef("a")))
					if err == nil && e != nil {
						return domaincore.ErrCommitUnknown
					}
					return err
				})
			}
			l, err := r.WalletLocker().Unlock(context.Background(), walletRef("a"), unlockRequest(pwd, secretmodel.ScopeWallet))
			if err == nil || l != (secretmodel.WalletUnlockLease{}) || material.Len() != 0 {
				t.Fatal("unlock fault exposed lease/material")
			}
			e, _ := r.cache.current(walletScope(walletRef("a")))
			if e != nil {
				t.Fatal("failed publication remained live")
			}
		})
	}
}

func TestMPCWalletUnlockDoesNotPublishOnUnknownCommit(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	c := context.Background()
	unsealRuntime(t, r, pwd)
	ref := walletRef("mpc")
	seedServiceWallet(t, r.wallets.store, ref, domaincore.WalletMPC2of2)
	_, err := r.Wallets().Create(c, ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
	expect(t, err, nil)
	for _, s := range []domaincore.WalletState{domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive} {
		changeWalletState(t, r.wallets.store, ref, s)
	}
	spent := false
	grant := authports.MPCUnlockGrant{Ref: ref, ConfigID: [32]byte{1}, ProofHash: [32]byte{2}, Duration: time.Minute, IssueBefore: time.Now().Add(time.Minute),
		Consume: func(context.Context) (bool, error) { fresh := !spent; spent = true; return fresh, nil },
		Check:   func(context.Context, storageports.TxPorts) error { return nil }}
	store := r.wallets.store
	r.wallets.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		err := store.WithinTransaction(c, fn)
		e, _ := r.cache.current(walletScope(ref))
		if err == nil && e != nil {
			// The transaction callback has returned but its commit is still unconfirmed.
			handle, err := r.OpenMPCConfigKey(c, ref, grant.ConfigID)
			if handle != nil || !errors.Is(err, domaincore.ErrWalletLocked) {
				t.Fatal("unconfirmed lease was readable", err)
			}
			return domaincore.ErrCommitUnknown
		}
		return err
	})
	status, err := r.UnlockMPCWallet(c, grant, pwd)
	expect(t, err, domaincore.ErrCommitUnknown)
	if !spent || status.Unlocked {
		t.Fatal("unknown commit reported a usable wallet")
	}
	r.wallets.store = store
	_, err = r.UnlockMPCWallet(c, grant, pwd)
	expect(t, err, domaincore.ErrWalletLocked)
	_, err = r.OpenMPCConfigKey(c, ref, grant.ConfigID)
	expect(t, err, domaincore.ErrWalletLocked)
}

func TestRuntimeLockWaitsForDeriveCleanup(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	l := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), l.Ref, l)
	expect(t, err, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	output := testSecret(t, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	r.wallets.deriver = deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
		close(entered)
		<-release
		return output, nil
	})
	done := make(chan error, 1)
	go func() {
		k, err := h.Derive(secretmodel.PurposeSeed)
		if k.Len() != 0 {
			done <- errors.New("late material")
			return
		}
		done <- err
	}()
	<-entered
	short, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	expect(t, r.WalletLocker().Lock(short, l.Ref), context.DeadlineExceeded)
	cancel()
	short, cancel = context.WithTimeout(context.Background(), 10*time.Millisecond)
	expect(t, r.WalletLocker().Lock(short, l.Ref), context.DeadlineExceeded)
	cancel()
	close(release)
	if err := <-done; err == nil {
		t.Fatal("locked derivation returned success")
	}
	if output.Len() != 0 {
		t.Fatal("in-flight result not cleared")
	}
	closeRuntime(t, r)
}

func TestRuntimeMetadataInvalidation(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	a := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), a.Ref, a)
	expect(t, err, nil)
	k, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	entry, _ := r.cache.current(walletScope(a.Ref))
	changeWalletState(t, r.wallets.store, a.Ref, domaincore.WalletAborting)
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrInvalidLease)
	// Lock drains any asynchronous revocation callbacks already in progress.
	select {
	case <-entry.done:
	case <-time.After(time.Second):
		t.Fatal("stale lease not revoked")
	}
	if entry.key.Len() != 0 || k.Len() != 0 {
		t.Fatal("stale state retained cache")
	}
}

func TestRuntimePermissionsAndPolicyAreServerOwned(t *testing.T) {
	r, p, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	var calls atomic.Int32
	original := p.unwrap
	p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
		calls.Add(1)
		return original(c, w, q)
	}
	req := unlockRequest(pwd, secretmodel.ScopeWallet)
	lease, err := r.WalletLocker().Unlock(context.Background(), walletRef("a"), req)
	expect(t, err, nil)
	req.Policy.Purposes[0] = secretmodel.PurposeMnemonic
	h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
	expect(t, err, nil)
	defer h.Destroy()
	_, err = h.Derive(secretmodel.PurposeMnemonic)
	expect(t, err, domaincore.ErrInvalidLease)
	if calls.Load() != 1 {
		t.Fatal("unauthorized operation reached protector")
	}
	req.Policy.Duration = 11 * time.Hour
	_, err = r.WalletLocker().Unlock(context.Background(), walletRef("b"), req)
	expect(t, err, domaincore.ErrInvalidArgument)
	if calls.Load() != 1 {
		t.Fatal("over-limit duration reached protector")
	}
	q := unlockRequest(pwd, secretmodel.ScopeInstance)
	q.Policy.Purposes = nil
	_, err = r.InstanceLocker().Unseal(context.Background(), testInstance, q)
	expect(t, err, domaincore.ErrInvalidArgument)
}

func TestRuntimeRootCredentialChangeInvalidatesWallet(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	l := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), l.Ref, l)
	expect(t, err, nil)
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	entry, _ := r.cache.current(walletScope(l.Ref))
	expect(t, r.instances.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		e, v, err := tx.InstanceKeys().Get(tx.Context(), testInstance)
		if err != nil {
			return err
		}
		_, err = tx.InstanceKeys().Put(tx.Context(), testInstance, &v, e)
		return err
	}), nil)
	_, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrInvalidLease)
	select {
	case <-entry.done:
	case <-time.After(time.Second):
		t.Fatal("root credential invalidation did not drain")
	}
	if entry.key.Len() != 0 || key.Len() != 0 {
		t.Fatal("stale root retained wallet material")
	}
}

func TestRuntimePanicAfterPublicationRevokesGrant(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	original := r.wallets.store
	var published *cachedKey
	r.wallets.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		err := original.WithinTransaction(c, fn)
		published, _ = r.cache.current(walletScope(walletRef("a")))
		if published != nil {
			panic("publication panic")
		}
		return err
	})
	func() {
		defer func() {
			if recover() != "publication panic" {
				t.Fatal("missing panic")
			}
		}()
		_, _ = r.WalletLocker().Unlock(context.Background(), walletRef("a"), unlockRequest(pwd, secretmodel.ScopeWallet))
	}()
	if published == nil || published.key.Len() != 0 {
		t.Fatal("published key survived panic")
	}
	e, _ := r.cache.current(walletScope(walletRef("a")))
	if e != nil {
		t.Fatal("published token survived panic")
	}
}

func TestRuntimePanicInDerivationRevokesCache(t *testing.T) {
	for _, kind := range []secretmodel.SecretScopeKind{secretmodel.ScopeInstance, secretmodel.ScopeWallet} {
		t.Run(string(kind), func(t *testing.T) {
			r, _, pwd := runtimeFixture(t, false)
			root := unsealRuntime(t, r, pwd)
			l := unlockWallet(t, r, pwd, walletRef("a"))
			panicDeriver := deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
				panic("derive panic")
			})
			var h secretmodel.DataKeyHandle
			var err error
			purpose := secretmodel.PurposeSeed
			scope := walletScope(l.Ref)
			if kind == secretmodel.ScopeInstance {
				r.instances.deriver = panicDeriver
				h, err = r.Instances().Open(context.Background(), testInstance, root)
				purpose = secretmodel.PurposeDeviceAudit
				scope = instanceScope(testInstance)
			} else {
				r.wallets.deriver = panicDeriver
				h, err = r.Wallets().Open(context.Background(), l.Ref, l)
			}
			expect(t, err, nil)
			entry, _ := r.cache.current(scope)
			func() {
				defer func() {
					if recover() != "derive panic" {
						t.Fatal("missing panic")
					}
				}()
				_, _ = h.Derive(purpose)
			}()
			if entry.key.Len() != 0 {
				t.Fatal("panic left cached key")
			}
			e, _ := r.cache.current(scope)
			if e != nil {
				t.Fatal("panic left grant")
			}
		})
	}
}
