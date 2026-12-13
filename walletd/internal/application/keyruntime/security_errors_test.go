//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

const errorCanary = "CANARY-private-password-seed-and-driver-path"

func assertSanitizedFailure(t *testing.T, result any, got, want, injected error) {
	t.Helper()
	// Equality is intentional: errors.Is alone would accept a retained wrapper
	// or errors.Join tree containing the original secret-bearing error.
	if got != want {
		t.Fatalf("error was not the exact stable category: got type %T, want %v", got, want)
	}
	if errors.Is(got, injected) || errors.Unwrap(got) != nil {
		t.Fatal("original error chain escaped")
	}
	if _, ok := got.(interface{ Unwrap() []error }); ok {
		t.Fatal("joined error chain escaped")
	}
	if result != nil && !reflect.ValueOf(result).IsZero() {
		t.Fatal("failure exposed a partial result")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Error("failed", "error", got)
	if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got)+log.String(), errorCanary) {
		t.Fatal("error formatting or logging exposed the canary")
	}
}

// Exercise public entry points with a dependency that violates its own safe-
// error contract. Application callers must still receive only stable codes.
func TestApplicationStorageErrorsAreSanitized(t *testing.T) {
	raw := errors.New(errorCanary)
	for _, fault := range []struct {
		name string
		err  error
		want error
	}{
		{"raw", raw, domaincore.ErrStorageFailure},
		{"wrapped-business", fmt.Errorf("%s: %w", errorCanary, domaincore.ErrStorageUnavailable), domaincore.ErrStorageUnavailable},
		{"joined-secret", errors.Join(raw, domaincore.ErrProtectorBusy), domaincore.ErrProtectorBusy},
		{"wrapped-canceled", fmt.Errorf("%s: %w", errorCanary, context.Canceled), context.Canceled},
		{"joined-deadline", errors.Join(raw, context.DeadlineExceeded), context.DeadlineExceeded},
		{"unknown-business-code", domaincore.ErrorCode(errorCanary), domaincore.ErrStorageFailure},
		{"unknown-secret-code", domaincore.SecretErrorCode(errorCanary), domaincore.ErrStorageFailure},
		{"nested-join", fmt.Errorf("%s: %w", errorCanary, errors.Join(raw, domaincore.ErrSecretAuthentication)), domaincore.ErrSecretAuthentication},
	} {
		t.Run(fault.name, func(t *testing.T) {
			r, _, pwd := runtimeFixture(t, false)
			store := r.instances.store
			ctx := context.Background()
			var calls int
			broken := uowFunc(func(context.Context, func(storageports.TxPorts) error) error {
				calls++
				return fault.err
			})
			initializer := newInitializer(t, broken)
			var root secretmodel.InstanceUnlockLease
			var wallet secretmodel.WalletUnlockLease
			for _, entry := range []struct {
				name string
				call func() (any, error)
			}{
				{"instance-create", func() (any, error) {
					return r.Instances().Create(ctx, testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
				}},
				{"wallet-create", func() (any, error) {
					return r.Wallets().Create(ctx, wallet.Ref, secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
				}},
				{"instance-open", func() (any, error) { return r.Instances().Open(ctx, testInstance, root) }},
				{"wallet-open", func() (any, error) { return r.Wallets().Open(ctx, wallet.Ref, wallet) }},
				{"instance-status", func() (any, error) { return r.InstanceLocker().Status(ctx, testInstance) }},
				{"wallet-status", func() (any, error) { return r.WalletLocker().Status(ctx, wallet.Ref) }},
				{"instance-unseal", func() (any, error) {
					return r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(pwd, secretmodel.ScopeInstance))
				}},
				{"wallet-unlock", func() (any, error) {
					return r.WalletLocker().Unlock(ctx, wallet.Ref, unlockRequest(pwd, secretmodel.ScopeWallet))
				}},
				{"instance-password-change", func() (any, error) {
					return r.PasswordChanges().ChangeInstancePassword(ctx, testInstance, changeRequest(t, pwd, "change-instance"))
				}},
				{"wallet-password-change", func() (any, error) {
					return r.PasswordChanges().ChangeWalletPassword(ctx, wallet.Ref, changeRequest(t, pwd, "change-wallet"))
				}},
				{"password-resolve", func() (any, error) { return r.PasswordChanges().Resolve(ctx, instanceScope(testInstance), "resolve") }},
				{"init-prepare", func() (any, error) { return initializer.Prepare(ctx, initRequest(t)) }},
				{"init-inspect", func() (any, error) { return initializer.Inspect(ctx, testInstance) }},
			} {
				t.Run(entry.name, func(t *testing.T) {
					// A previous failed read may intentionally revoke its grant. Issue
					// fresh grants with healthy storage before testing the next entry.
					r.instances.store, r.wallets.store = store, store
					root = unsealRuntime(t, r, pwd)
					wallet = unlockWallet(t, r, pwd, walletRef("a"))
					r.instances.store, r.wallets.store = broken, broken
					calls = 0
					result, err := entry.call()
					assertSanitizedFailure(t, result, err, fault.want, fault.err)
					if calls == 0 {
						t.Fatal("test did not reach the injected dependency")
					}
				})
			}
		})
	}
}

// A dependency can return both material and an error. The failed public call
// must destroy the material, not merely hide it in its returned result.
func TestApplicationCryptoErrorsDestroyPartialKeys(t *testing.T) {
	ctx := context.Background()
	injected := fmt.Errorf("%s: %w", errorCanary, errors.Join(errors.New(errorCanary), domaincore.ErrSecretAuthentication))
	for _, entry := range []string{"instance-unseal", "wallet-unlock", "instance-password-change", "wallet-password-change", "init-verify", "init-replay"} {
		t.Run(entry, func(t *testing.T) {
			r, p, pwd := runtimeFixture(t, false)
			unsealRuntime(t, r, pwd)
			partial := testSecret(t, strings.Repeat("CANARY-plaintext", 2))
			calls := 0
			fail := func(context.Context, secretmodel.WrappedKeyMaterial, secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				calls++
				return partial, injected
			}
			p.unwrap = fail
			var result any
			var err error
			credentials := []secretmodel.SecretBytes{pwd}
			switch entry {
			case "instance-unseal":
				result, err = r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(pwd, secretmodel.ScopeInstance))
			case "wallet-unlock":
				result, err = r.WalletLocker().Unlock(ctx, walletRef("a"), unlockRequest(pwd, secretmodel.ScopeWallet))
			case "instance-password-change":
				req := changeRequest(t, pwd, "change-instance")
				credentials = []secretmodel.SecretBytes{req.OldPassword, req.NewPassword}
				result, err = r.PasswordChanges().ChangeInstancePassword(ctx, testInstance, req)
			case "wallet-password-change":
				req := changeRequest(t, pwd, "change-wallet")
				credentials = []secretmodel.SecretBytes{req.OldPassword, req.NewPassword}
				result, err = r.PasswordChanges().ChangeWalletPassword(ctx, walletRef("a"), req)
			default:
				store, _ := emptyInitStore(t)
				s, protector := fastInitializer(t, store)
				req := initRequest(t)
				credentials = []secretmodel.SecretBytes{req.Password}
				if entry == "init-replay" {
					_, err = s.Prepare(ctx, req)
					expect(t, err, nil)
				}
				protector.unwrap = fail
				result, err = s.Prepare(ctx, req)
			}
			assertSanitizedFailure(t, result, err, domaincore.ErrSecretAuthentication, injected)
			if calls != 1 || partial.Len() != 0 {
				t.Fatal("failed unwrap did not destroy its partial plaintext")
			}
			// Check the actual request credentials, including both passwords on
			// change requests and the initializer's independent password.
			for _, credential := range credentials {
				if credential.Len() == 0 {
					t.Fatal("failure destroyed caller-owned password")
				}
			}
		})
	}
}

func TestDataKeyHandleErrorDestroysPartialDerivation(t *testing.T) {
	for _, kind := range []secretmodel.SecretScopeKind{secretmodel.ScopeInstance, secretmodel.ScopeWallet} {
		t.Run(string(kind), func(t *testing.T) {
			r, _, pwd := runtimeFixture(t, false)
			ctx := context.Background()
			root := unsealRuntime(t, r, pwd)
			var handle secretmodel.DataKeyHandle
			var err error
			purpose := secretmodel.PurposeDeviceAudit
			if kind == secretmodel.ScopeInstance {
				handle, err = r.Instances().Open(ctx, testInstance, root)
			} else {
				lease := unlockWallet(t, r, pwd, walletRef("a"))
				handle, err = r.Wallets().Open(ctx, lease.Ref, lease)
				purpose = secretmodel.PurposeSeed
			}
			expect(t, err, nil)
			defer handle.Destroy()
			partial := testSecret(t, strings.Repeat("CANARY-plaintext", 2))
			injected := errors.Join(errors.New(errorCanary), domaincore.ErrKeyDerivation)
			calls := 0
			broken := deriveFunc(func(secretmodel.SecretBytes, secretmodel.DataKeyContext, secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
				calls++
				return partial, injected
			})
			r.instances.deriver, r.wallets.deriver = broken, broken
			result, err := handle.Derive(purpose)
			assertSanitizedFailure(t, result, err, domaincore.ErrKeyDerivation, injected)
			if calls != 1 || partial.Len() != 0 {
				t.Fatal("failed derivation retained its partial plaintext")
			}
		})
	}
}
