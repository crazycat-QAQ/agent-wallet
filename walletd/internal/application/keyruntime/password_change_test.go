//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func changeRequest(t *testing.T, old secretmodel.SecretBytes, id string) secretmodel.PasswordChangeRequest {
	return secretmodel.PasswordChangeRequest{OperationID: domaincore.OperationID(id), OldPassword: old, NewPassword: testSecret(t, "CANARY-new-password-for-"+id)}
}

func zeroChangeResult(t *testing.T, r secretmodel.PasswordChangeResult) {
	t.Helper()
	if r != (secretmodel.PasswordChangeResult{}) {
		t.Fatal("partial password-change result")
	}
}

func storedReceipt(t *testing.T, r *KeyRuntime, scope secretmodel.SecretScope, id domaincore.OperationID) (secretmodel.PasswordChangeRecord, error) {
	t.Helper()
	var record secretmodel.PasswordChangeRecord
	err := r.instances.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var err error
		record, err = tx.PasswordChanges().Get(tx.Context(), scope, id)
		return err
	})
	return record, err
}

func TestPasswordChangeAlwaysRequiresOldPasswordAndActivatesAtomically(t *testing.T) {
	r, _, old, directory := runtimeFixtureAt(t, true)
	ctx := context.Background()
	root := unsealRuntime(t, r, old)
	a := unlockWallet(t, r, old, walletRef("a"))
	b := unlockWallet(t, r, old, walletRef("b"))
	ih, err := r.Instances().Open(ctx, testInstance, root)
	expect(t, err, nil)
	ah, err := r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, nil)
	bh, err := r.Wallets().Open(ctx, b.Ref, b)
	expect(t, err, nil)
	defer bh.Destroy()
	ak, err := ah.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	bk, err := bh.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	ik, err := ih.Derive(secretmodel.PurposeDeviceAudit)
	expect(t, err, nil)
	plain := testSecret(t, "CANARY-seed-unchanged-by-password-change")
	aad := secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: ah.Scope(), Type: secretmodel.SecretSeed, LogicalKey: "seed"}, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-a", DataKeyVersion: 1, EnvelopeVersion: 1}
	cipher := envelopecipher.XChaCha20Poly1305{}
	blob, err := cipher.Encrypt(ctx, plain, aad, ah)
	expect(t, err, nil)
	expect(t, r.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, err := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blob)
		return err
	}), nil)
	changer := r.PasswordChanges()
	request := changeRequest(t, old, "wallet-change")
	wrong := request
	wrong.OldPassword = testSecret(t, "wrong-old-password")
	result, err := changer.ChangeWalletPassword(ctx, a.Ref, wrong)
	expect(t, err, domaincore.ErrSecretAuthentication)
	zeroChangeResult(t, result)
	if ak.Len() == 0 || ik.Len() == 0 || bk.Len() == 0 {
		t.Fatal("wrong password revoked active leases")
	}
	key, err := ah.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	key.Destroy()
	// The same requirement applies to IDK even while it is cached/unsealed.
	result, err = changer.ChangeInstancePassword(ctx, testInstance, wrong)
	expect(t, err, domaincore.ErrSecretAuthentication)
	zeroChangeResult(t, result)
	if ik.Len() == 0 {
		t.Fatal("wrong instance password revoked lease")
	}
	result, err = changer.ChangeWalletPassword(ctx, a.Ref, request)
	expect(t, err, nil)
	if !result.Applied || result.CredentialVersion != 2 || result.DataKeyVersion != 1 {
		t.Fatal("wrong activation result")
	}
	if ak.Len() != 0 || ik.Len() == 0 || bk.Len() == 0 {
		t.Fatal("wallet change crossed isolation boundary")
	}
	_, err = r.Wallets().Open(ctx, a.Ref, a)
	expect(t, err, domaincore.ErrWalletLocked)
	_, err = r.WalletLocker().Unlock(ctx, a.Ref, unlockRequest(old, secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrSecretAuthentication)
	fresh := unlockWallet(t, r, request.NewPassword, a.Ref)
	freshHandle, err := r.Wallets().Open(ctx, a.Ref, fresh)
	expect(t, err, nil)
	defer freshHandle.Destroy()
	decrypted, err := cipher.Decrypt(ctx, blob, aad, freshHandle)
	expect(t, err, nil)
	defer decrypted.Destroy()
	expect(t, decrypted.Use(func(got []byte) error {
		return plain.Use(func(want []byte) error {
			if !bytes.Equal(got, want) {
				t.Fatal("secret changed")
			}
			return nil
		})
	}), nil)
	expect(t, r.wallets.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		saved, v, err := tx.Secrets().Get(tx.Context(), aad.Secret)
		if err != nil {
			return err
		}
		if v != 1 || !reflect.DeepEqual(saved, blob) {
			t.Fatal("secret blob was reencrypted")
		}
		return nil
	}), nil)
	receipt, err := storedReceipt(t, r, walletScope(a.Ref), request.OperationID)
	expect(t, err, nil)
	snap, err := r.wallets.read(ctx, a.Ref, false)
	expect(t, err, nil)
	if receipt.CredentialVersion != 2 || receipt.WrapperHash != wrapperFingerprint(snap.envelope.WrappedWDK, 1) {
		t.Fatal("receipt differs from committed wrapper")
	}
	result, err = changer.ChangeWalletPassword(ctx, a.Ref, request)
	expect(t, err, domaincore.ErrAlreadyExists)
	zeroChangeResult(t, result)
	result, err = changer.Resolve(ctx, walletScope(a.Ref), request.OperationID)
	expect(t, err, nil)
	if !result.Applied || result.CredentialVersion != 2 {
		t.Fatal("receipt replay failed")
	}
	rootReq := changeRequest(t, old, "instance-change")
	result, err = changer.ChangeInstancePassword(ctx, testInstance, rootReq)
	expect(t, err, nil)
	if !result.Applied || ik.Len() != 0 || bk.Len() != 0 {
		t.Fatal("instance change did not seal all grants")
	}
	_, err = r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(old, secretmodel.ScopeInstance))
	expect(t, err, domaincore.ErrSecretAuthentication)
	unsealRuntime(t, r, rootReq.NewPassword)
	unlockWallet(t, r, request.NewPassword, a.Ref)
	unlockWallet(t, r, old, b.Ref)
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
		raw, err := os.ReadFile(filepath.Join(directory, name))
		if os.IsNotExist(err) && name != localfs.DatabaseFileName {
			continue
		}
		expect(t, err, nil)
		for _, secret := range []secretmodel.SecretBytes{old, request.NewPassword, rootReq.NewPassword, plain} {
			expect(t, secret.Use(func(p []byte) error {
				if bytes.Contains(raw, p) {
					t.Fatal("plaintext password/secret persisted")
				}
				return nil
			}), nil)
		}
	}
	if _, err = json.Marshal(request); err == nil {
		t.Fatal("password request encoded")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", request, request), "CANARY-new-password") {
		t.Fatal("password request formatted plaintext")
	}
	// A fresh runtime can resolve the durable receipt without holding a lease.
	closeRuntime(t, r)
	next, err := NewKeyRuntime(r.instances.store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, err, nil)
	defer closeRuntime(t, next)
	result, err = next.PasswordChanges().Resolve(ctx, walletScope(a.Ref), request.OperationID)
	expect(t, err, nil)
	if !result.Applied {
		t.Fatal("receipt missing after runtime restart")
	}
}

type changeTx struct {
	storageports.TxPorts
	receipts storageports.PasswordChangeRepository
}

func (t changeTx) PasswordChanges() storageports.PasswordChangeRepository { return t.receipts }

type failReceipt struct {
	storageports.PasswordChangeRepository
}

func (f failReceipt) Create(context.Context, secretmodel.PasswordChangeRecord) error {
	return errors.New("CANARY-receipt-failure")
}

func TestPasswordChangeFaultsAndUncertainResolution(t *testing.T) {
	for _, stage := range []string{"old-error", "old-short", "wrap-error", "verify-error", "verify-wrong", "cancel", "receipt", "unknown-before", "unknown-after", "panic-before", "panic-after"} {
		t.Run(stage, func(t *testing.T) {
			r, p, old := runtimeFixture(t, false)
			unsealRuntime(t, r, old)
			lease := unlockWallet(t, r, old, walletRef("a"))
			h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
			expect(t, err, nil)
			defer h.Destroy()
			held, err := h.Derive(secretmodel.PurposeSeed)
			expect(t, err, nil)
			req := changeRequest(t, old, "change-fault")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var temporaries []secretmodel.SecretBytes
			calls := 0
			unwrap := p.unwrap
			wrap := p.wrap
			p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				calls++
				key, err := unwrap(c, w, q)
				if (stage == "old-short" && calls == 1) || (stage == "verify-wrong" && calls == 2) {
					key.Destroy()
					raw := bytes.Repeat([]byte{9}, 32)
					if calls == 1 {
						raw = raw[:31]
					}
					key, _ = secretmodel.NewSecretBytes(raw)
					clear(raw)
				}
				temporaries = append(temporaries, key)
				if (stage == "old-error" && calls == 1) || (stage == "verify-error" && calls == 2) {
					return key, errors.New("CANARY-unwrap-failure")
				}
				if stage == "cancel" && calls == 2 {
					cancel()
				}
				return key, err
			}
			p.wrap = func(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
				if stage == "wrap-error" {
					return secretmodel.WrappedKeyMaterial{}, errors.New("CANARY-wrap-failure")
				}
				return wrap(c, k, q)
			}
			store := r.instances.store
			txCount := 0
			r.instances.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
				txCount++
				if txCount != 3 {
					return store.WithinTransaction(c, fn)
				}
				if stage == "receipt" {
					return store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(changeTx{tx, failReceipt{tx.PasswordChanges()}}) })
				}
				if stage == "unknown-before" || stage == "panic-before" {
					_ = store.WithinTransaction(c, func(tx storageports.TxPorts) error {
						if err := fn(tx); err != nil {
							return err
						}
						if stage == "panic-before" {
							panic("activation panic")
						}
						return domaincore.ErrStorageFailure
					})
					return domaincore.ErrCommitUnknown
				}
				err := store.WithinTransaction(c, fn)
				if err == nil && stage == "unknown-after" {
					return domaincore.ErrCommitUnknown
				}
				if err == nil && stage == "panic-after" {
					panic("activation panic")
				}
				return err
			})
			var result secretmodel.PasswordChangeResult
			func() {
				if strings.HasPrefix(stage, "panic") {
					defer func() {
						if recover() != "activation panic" {
							t.Fatal("missing activation panic")
						}
					}()
				}
				result, err = r.PasswordChanges().ChangeWalletPassword(ctx, lease.Ref, req)
				if err == nil {
					t.Fatal("fault returned success")
				}
				zeroChangeResult(t, result)
				if strings.Contains(err.Error(), "CANARY") {
					t.Fatal("raw fault leaked")
				}
			}()
			for _, key := range temporaries {
				if key.Len() != 0 {
					t.Fatal("temporary plaintext survived failure")
				}
			}
			committed := stage == "unknown-after" || stage == "panic-after"
			uncertain := strings.HasPrefix(stage, "unknown") || strings.HasPrefix(stage, "panic")
			snap, readErr := r.wallets.read(context.Background(), lease.Ref, false)
			expect(t, readErr, nil)
			expected := domaincore.StateVersion(1)
			if committed {
				expected = 2
			}
			if snap.version != expected {
				t.Fatal("wrapper transaction not atomic")
			}
			record, readErr := storedReceipt(t, r, walletScope(lease.Ref), req.OperationID)
			if committed {
				expect(t, readErr, nil)
				if record.CredentialVersion != 2 {
					t.Fatal("wrong receipt")
				}
			} else {
				expect(t, readErr, domaincore.ErrNotFound)
			}
			if uncertain {
				if held.Len() != 0 {
					t.Fatal("uncertain activation retained lease")
				}
				_, e := r.WalletLocker().Unlock(context.Background(), lease.Ref, unlockRequest(old, secretmodel.ScopeWallet))
				expect(t, e, domaincore.ErrPasswordChangeUncertain)
				_, e = r.PasswordChanges().Resolve(context.Background(), walletScope(lease.Ref), "different-id")
				expect(t, e, domaincore.ErrIdempotencyConflict)
				result, e = r.PasswordChanges().Resolve(context.Background(), walletScope(lease.Ref), req.OperationID)
				expect(t, e, nil)
				if result.Applied != committed || result.CredentialVersion != expected {
					t.Fatal("wrong reconciliation outcome")
				}
				status, e := r.WalletLocker().Status(context.Background(), lease.Ref)
				expect(t, e, nil)
				if status.Unlocked {
					t.Fatal("resolve auto-unlocked")
				}
			} else if stage != "receipt" && held.Len() == 0 {
				t.Fatal("pre-activation failure revoked valid lease")
			}
		})
	}
}

func TestPasswordChangeWorksWithoutLeaseAndRejectsMissingCredentials(t *testing.T) {
	r, p, old := runtimeFixture(t, false)
	ctx := context.Background()
	req := changeRequest(t, old, "without-lease")
	// No Unseal or Unlock call, and durable normal LOCKED is also supported.
	changeWalletState(t, r.wallets.store, walletRef("a"), domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive, domaincore.WalletLocked)
	result, err := r.PasswordChanges().ChangeWalletPassword(ctx, walletRef("a"), req)
	expect(t, err, nil)
	if !result.Applied {
		t.Fatal("locked password change failed")
	}
	var calls atomic.Int32
	original := p.unwrap
	p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
		calls.Add(1)
		return original(c, w, q)
	}
	for _, bad := range []secretmodel.PasswordChangeRequest{{OperationID: "no-passwords"}, {OperationID: "no-old", NewPassword: req.NewPassword}, {OperationID: "no-new", OldPassword: old}, {OldPassword: old, NewPassword: req.NewPassword}} {
		result, err = r.PasswordChanges().ChangeInstancePassword(ctx, testInstance, bad)
		expect(t, err, domaincore.ErrInvalidArgument)
		zeroChangeResult(t, result)
	}
	if calls.Load() != 0 {
		t.Fatal("missing credentials reached crypto")
	}
	if _, ok := reflect.TypeOf(r.Instances()).MethodByName("Rewrap"); ok {
		t.Fatal("instance lease rewrap API remains")
	}
	if _, ok := reflect.TypeOf(r.Wallets()).MethodByName("Rewrap"); ok {
		t.Fatal("wallet lease rewrap API remains")
	}
	if _, ok := reflect.TypeOf(secretmodel.UnlockPolicy{}).FieldByName("CanRewrap"); ok {
		t.Fatal("lease password-change permission remains")
	}
}

func TestPasswordChangeFreezesNewUnlocksAndDrainsOldUse(t *testing.T) {
	r, _, old := runtimeFixture(t, false)
	unsealRuntime(t, r, old)
	l := unlockWallet(t, r, old, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), l.Ref, l)
	expect(t, err, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	temp := testSecret(t, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	r.wallets.deriver = deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
		close(entered)
		<-release
		return temp, nil
	})
	derived := make(chan error, 1)
	go func() {
		key, err := h.Derive(secretmodel.PurposeSeed)
		if key.Len() != 0 {
			derived <- errors.New("late derived material")
			return
		}
		derived <- err
	}()
	<-entered
	changed := make(chan error, 1)
	go func() {
		_, err := r.PasswordChanges().ChangeWalletPassword(context.Background(), l.Ref, changeRequest(t, old, "wait-for-borrow"))
		changed <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		r.cache.mu.Lock()
		frozen := r.cache.changes[walletScope(l.Ref)] != nil
		r.cache.mu.Unlock()
		if frozen {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("change did not freeze")
		}
		time.Sleep(time.Millisecond)
	}
	_, err = r.WalletLocker().Unlock(context.Background(), l.Ref, unlockRequest(old, secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrSecretInUse)
	select {
	case <-changed:
		close(release)
		t.Fatal("activation overtook old use")
	default:
	}
	close(release)
	if err = <-derived; err == nil {
		t.Fatal("old derivation returned material")
	}
	expect(t, <-changed, nil)
	if temp.Len() != 0 {
		t.Fatal("old derived key survived activation")
	}
}

func TestPasswordChangeConcurrentPreparedCandidateLosesCAS(t *testing.T) {
	r, p, old := runtimeFixture(t, false)
	ctx := context.Background()
	unsealRuntime(t, r, old)
	var winnerHandle secretmodel.WalletKeyHandle
	var winnerKey secretmodel.SecretBytes
	outer := changeRequest(t, old, "first-prepared")
	inner := changeRequest(t, old, "winning-change")
	original := p.wrap
	interleave := true
	p.wrap = func(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
		if interleave {
			interleave = false
			result, err := r.PasswordChanges().ChangeWalletPassword(c, walletRef("a"), inner)
			expect(t, err, nil)
			if !result.Applied {
				t.Fatal("interleaved change failed")
			}
			l := unlockWallet(t, r, inner.NewPassword, walletRef("a"))
			winnerHandle, err = r.Wallets().Open(ctx, l.Ref, l)
			expect(t, err, nil)
			winnerKey, err = winnerHandle.Derive(secretmodel.PurposeSeed)
			expect(t, err, nil)
		}
		return original(c, k, q)
	}
	result, err := r.PasswordChanges().ChangeWalletPassword(ctx, walletRef("a"), outer)
	expect(t, err, domaincore.ErrVersionConflict)
	zeroChangeResult(t, result)
	defer winnerHandle.Destroy()
	if winnerKey.Len() == 0 {
		t.Fatal("stale candidate revoked winner lease")
	}
	snap, err := r.wallets.read(ctx, walletRef("a"), false)
	expect(t, err, nil)
	if snap.version != 2 {
		t.Fatal("stale candidate overwrote winner")
	}
	_, err = storedReceipt(t, r, walletScope(walletRef("a")), outer.OperationID)
	expect(t, err, domaincore.ErrNotFound)
	_, err = storedReceipt(t, r, walletScope(walletRef("a")), inner.OperationID)
	expect(t, err, nil)
}

func TestPasswordChangeLockOrCloseDuringPreparation(t *testing.T) {
	for _, action := range []string{"lock", "close"} {
		t.Run(action, func(t *testing.T) {
			r, p, old := runtimeFixture(t, false)
			unsealRuntime(t, r, old)
			l := unlockWallet(t, r, old, walletRef("a"))
			wrap := p.wrap
			p.wrap = func(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
				if action == "lock" {
					expect(t, r.WalletLocker().Lock(context.Background(), l.Ref), nil)
				} else {
					short, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
					expect(t, r.Close(short), context.DeadlineExceeded)
					cancel()
				}
				return wrap(c, k, q)
			}
			result, err := r.PasswordChanges().ChangeWalletPassword(context.Background(), l.Ref, changeRequest(t, old, "interrupted-change"))
			if err == nil {
				t.Fatal("canceled change activated")
			}
			zeroChangeResult(t, result)
			snap, err := r.wallets.read(context.Background(), l.Ref, false)
			expect(t, err, nil)
			if snap.version != 1 {
				t.Fatal("canceled change altered wrapper")
			}
		})
	}
}

func TestPasswordActivationGateConcurrentUnknownResult(t *testing.T) {
	cache := newKeyCache(testInstance)
	ctx := context.Background()
	scope := walletScope(walletRef("a"))
	for i := 0; i < 100; i++ {
		a, err := cache.freezeChange(ctx, &passwordActivation{scope: scope, id: "first"})
		expect(t, err, nil)
		done := make(chan struct{})
		go func() { cache.finishChange(a, true); close(done) }()
		_, err = cache.freezeChange(ctx, &passwordActivation{scope: scope, id: "second"})
		if !errors.Is(err, domaincore.ErrSecretInUse) && !errors.Is(err, domaincore.ErrPasswordChangeUncertain) {
			t.Fatal("overlapping activation admitted")
		}
		<-done
		cache.finishChange(a, false)
	}
	expect(t, cache.close(ctx), nil)
}
