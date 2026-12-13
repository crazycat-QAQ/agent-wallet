//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Test-only paused use. No production hook retains or exposes the borrowed slice.
func pausePurposeUse(t *testing.T, key secretmodel.SecretBytes) func() {
	t.Helper()
	entered, resume := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	var owned []byte
	go func() {
		finished <- key.Use(func(raw []byte) error {
			owned = raw
			close(entered)
			<-resume
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("purpose-key Use did not start")
	}
	var once sync.Once
	finish := func() {
		once.Do(func() {
			key.Destroy()
			close(resume)
			expect(t, <-finished, domaincore.ErrSecretDestroyed)
			if !purposeKeyCleared(key) || !bytes.Equal(owned, make([]byte, len(owned))) {
				t.Fatal("purpose-key callback finished without physical erasure")
			}
		})
	}
	t.Cleanup(finish)
	return finish
}

func TestRuntimeLifecycleWaitsForActivePurposeUse(t *testing.T) {
	for _, mode := range []string{"lock", "seal", "close", "change"} {
		t.Run(mode, func(t *testing.T) {
			r, _, pwd := runtimeFixture(t, false)
			unsealRuntime(t, r, pwd)
			lease := unlockWallet(t, r, pwd, walletRef("a"))
			h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
			expect(t, err, nil)
			key, err := h.Derive(secretmodel.PurposeSeed)
			expect(t, err, nil)
			finish := pausePurposeUse(t, key)
			request := changeRequest(t, pwd, "active-purpose-use-"+mode)
			action := func(ctx context.Context) error {
				switch mode {
				case "lock":
					return r.WalletLocker().Lock(ctx, lease.Ref)
				case "seal":
					return r.InstanceLocker().Seal(ctx, testInstance)
				case "close":
					return r.Close(ctx)
				default:
					_, err := r.PasswordChanges().ChangeWalletPassword(ctx, lease.Ref, request)
					return err
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			expect(t, action(ctx), context.DeadlineExceeded)
			if key.Len() != 0 || purposeKeyCleared(key) {
				t.Fatal("lifecycle action must revoke immediately but retain the active buffer")
			}
			r.cache.mu.Lock()
			borrows := r.cache.borrows
			r.cache.mu.Unlock()
			if borrows != 1 {
				t.Fatal("cache released the handle before its active purpose-key use ended")
			}
			_, err = h.Derive(secretmodel.PurposeSeed)
			expect(t, err, domaincore.ErrSecretDestroyed)
			finish()
			ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			expect(t, action(ctx), nil)
		})
	}
}

func TestPurposeHandleRetainsDestroyedActiveUseAcrossDerive(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	lease := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
	expect(t, err, nil)
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	finish := pausePurposeUse(t, key)
	key.Destroy()
	next, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	next.Destroy()
	h.Destroy()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	expect(t, r.WalletLocker().Lock(ctx, lease.Ref), context.DeadlineExceeded)
	finish()
	expect(t, r.WalletLocker().Lock(context.Background(), lease.Ref), nil)
}

func TestPurposeHandleDestroyFromActiveUseDoesNotBlock(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	lease := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
	expect(t, err, nil)
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	done := make(chan error, 1)
	go func() {
		done <- key.Use(func([]byte) error {
			h.Destroy()
			if purposeKeyCleared(key) {
				return errors.New("handle cleared a buffer still borrowed by this callback")
			}
			return nil
		})
	}()
	select {
	case err = <-done:
		expect(t, err, domaincore.ErrSecretDestroyed)
	case <-time.After(3 * time.Second):
		t.Fatal("Handle.Destroy waited on its own Use callback")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	expect(t, r.WalletLocker().Lock(ctx, lease.Ref), nil)
}

func TestPurposeHandleQuotaCountsRevokedActiveBuffers(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	unsealRuntime(t, r, pwd)
	lease := unlockWallet(t, r, pwd, walletRef("a"))
	h, err := r.Wallets().Open(context.Background(), lease.Ref, lease)
	expect(t, err, nil)
	var finishers []func()
	for range maxOutstandingPurposeKeys {
		key, err := h.Derive(secretmodel.PurposeSeed)
		expect(t, err, nil)
		finishers = append(finishers, pausePurposeUse(t, key))
		key.Destroy()
	}
	key, err := h.Derive(secretmodel.PurposeSeed)
	expect(t, err, domaincore.ErrSecretInUse)
	if key.Len() != 0 {
		t.Fatal("quota failure returned purpose-key material")
	}
	for _, finish := range finishers {
		finish()
	}
	key, err = h.Derive(secretmodel.PurposeSeed)
	expect(t, err, nil)
	key.Destroy()
	h.Destroy()
}

func TestPurposeHandleDrainsInterruptedDerivationResult(t *testing.T) {
	for _, mode := range []string{"error", "panic", "goexit", "cancel", "destroy"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			key := testSecret(t, "interrupted-purpose-result-32byte")
			finish := pausePurposeUse(t, key)
			released, returned := make(chan struct{}), make(chan struct{})
			var count atomic.Int32
			var h *purposeHandle
			h = newPurposeHandle(ctx, context.Background(), time.Now().Add(time.Minute), secretmodel.DataKeyContext{Scope: walletScope(walletRef("a"))}, []secretmodel.SecretPurpose{secretmodel.PurposeSeed}, func(_ secretmodel.SecretPurpose, result *secretmodel.SecretBytes) error {
				*result = key
				switch mode {
				case "error":
					return errors.New("private injected derivation failure")
				case "panic":
					panic("interrupted derivation")
				case "goexit":
					runtime.Goexit()
				case "cancel":
					cancel()
				case "destroy":
					h.Destroy()
				}
				return nil
			}, func() {
				count.Add(1)
				close(released)
			})
			t.Cleanup(h.Destroy)
			go func() {
				defer close(returned)
				defer func() { _ = recover() }()
				result, err := h.Derive(secretmodel.PurposeSeed)
				if err == nil || result.Len() != 0 {
					t.Error("interrupted derivation returned success or material")
				}
			}()
			<-returned
			h.Destroy()
			h.Destroy()
			select {
			case <-released:
				t.Fatal("interrupted derivation released its still-active result")
			default:
			}
			finish()
			select {
			case <-released:
			case <-time.After(3 * time.Second):
				t.Fatal("cleared derivation result did not release its handle")
			}
			if count.Load() != 1 {
				t.Fatal("handle released more than once")
			}
		})
	}
}
