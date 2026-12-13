//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type deviceCipherProbe struct {
	cryptoports.EnvelopeCipher
	decrypt func(context.Context, secretmodel.EncryptedSecretEnvelope, secretmodel.SecretAAD, secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error)
}

func (p deviceCipherProbe) Decrypt(c context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	return p.decrypt(c, e, a, h)
}

func TestIdentityUnsealPublicationFailureNeverLeavesGrant(t *testing.T) {
	for _, mode := range []string{"before", "after", "panic"} {
		t.Run(mode, func(t *testing.T) {
			r, store, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			fault := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
				published := false
				err := store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
					if err := fn(tx); err != nil {
						return err
					}
					entry, _ := r.cache.current(instanceScope(testInstance))
					published = entry != nil
					if published && mode == "before" {
						return domaincore.ErrCommitUnknown
					}
					if published && mode == "panic" {
						panic("identity publication panic")
					}
					return nil
				})
				if published && err == nil && mode == "after" {
					return domaincore.ErrCommitUnknown
				}
				return err
			})
			r.instances.store = fault
			func() {
				if mode == "panic" {
					defer func() {
						if recover() != "identity publication panic" {
							t.Fatal("missing panic")
						}
					}()
				}
				lease, err := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
				expect(t, err, domaincore.ErrCommitUnknown)
				if lease != (secretmodel.InstanceUnlockLease{}) {
					t.Fatal("uncertain grant escaped")
				}
			}()
			status, err := r.InstanceLocker().Status(context.Background(), testInstance)
			expect(t, err, nil)
			if status.Unlocked {
				t.Fatal("uncertain publication left runtime unlocked")
			}
		})
	}
}

func TestIdentityUnsealFailureDestroysPartialPlaintext(t *testing.T) {
	for _, stage := range []string{"unseal", "open"} {
		t.Run(stage, func(t *testing.T) {
			r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			var lease secretmodel.InstanceUnlockLease
			if stage == "open" {
				lease = unsealRuntime(t, r, req.Password)
			}
			base := r.identity.cipher
			var retained secretmodel.SecretBytes
			r.identity.cipher = deviceCipherProbe{EnvelopeCipher: base, decrypt: func(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
				var err error
				retained, err = base.Decrypt(ctx, e, a, h)
				if err != nil {
					return retained, err
				}
				return retained, errors.New("CANARY-partial-device-plaintext")
			}}
			if stage == "unseal" {
				got, err := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
				if err == nil || got != (secretmodel.InstanceUnlockLease{}) {
					t.Fatal("partial decrypt unsealed")
				}
			} else {
				got, err := r.Devices().Open(context.Background(), lease)
				if err == nil || got != nil {
					t.Fatal("partial decrypt returned handle")
				}
			}
			if retained.Len() != 0 {
				t.Fatal("partial plaintext retained")
			}
			select {
			case <-retained.Cleared():
			default:
				t.Fatal("plaintext not physically cleared")
			}
			r.cache.mu.Lock()
			borrows := r.cache.borrows
			r.cache.mu.Unlock()
			if borrows != 0 {
				t.Fatal("failed open retained borrow")
			}
		})
	}
}

func TestIdentityUnsealSealAndCloseCancelLateDecryption(t *testing.T) {
	for _, action := range []string{"seal", "close"} {
		t.Run(action, func(t *testing.T) {
			r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			entered, release := make(chan struct{}), make(chan struct{})
			base := r.identity.cipher
			var retained secretmodel.SecretBytes
			r.identity.cipher = deviceCipherProbe{EnvelopeCipher: base, decrypt: func(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
				var err error
				retained, err = base.Decrypt(ctx, e, a, h)
				if err != nil {
					return retained, err
				}
				close(entered)
				<-release
				return retained, nil
			}}
			type result struct {
				lease secretmodel.InstanceUnlockLease
				err   error
			}
			done := make(chan result, 1)
			go func() {
				l, e := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
				done <- result{l, e}
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("decrypt not entered")
			}
			if action == "seal" {
				expect(t, r.InstanceLocker().Seal(context.Background(), testInstance), nil)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				expect(t, r.Close(ctx), context.DeadlineExceeded)
			}
			close(release)
			out := <-done
			if out.err == nil || out.lease != (secretmodel.InstanceUnlockLease{}) {
				t.Fatal("late decrypted identity resurrected grant")
			}
			if retained.Len() != 0 {
				t.Fatal("cancelled plaintext retained")
			}
			if action == "close" {
				closeRuntime(t, r)
			} else {
				status, err := r.InstanceLocker().Status(context.Background(), testInstance)
				expect(t, err, nil)
				if status.Unlocked {
					t.Fatal("sealed runtime resurrected")
				}
			}
		})
	}
}

func TestIdentityRuntimeRestartDoesNotAcceptOldLease(t *testing.T) {
	r, store, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	h := openDevice(t, r, lease)
	closeRuntime(t, r)
	resumed, err := NewIdentityKeyRuntime(store, entropy.System{}, r.instances.deriver, r.instances.protectors, r.identity.cipher, r.identity.codec, r.identity.signatures, runtimeOptions(), domaincore.RoleLocal)
	expect(t, err, nil)
	defer closeRuntime(t, resumed)
	status, err := resumed.InstanceLocker().Status(context.Background(), testInstance)
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("restart restored grant")
	}
	got, err := resumed.Devices().Open(context.Background(), lease)
	expect(t, err, domaincore.ErrInstanceSealed)
	if got != nil {
		t.Fatal("restart trusted old token")
	}
	newHandle := openDevice(t, resumed, unsealRuntime(t, resumed, req.Password))
	if h.Identity() != newHandle.Identity() {
		t.Fatal("restart changed device identity")
	}
}

func TestDeviceCoreRuntimeHasNoIdentityCapability(t *testing.T) {
	r, _, pwd := runtimeFixture(t, false)
	lease := unsealRuntime(t, r, pwd)
	h, err := r.Devices().Open(context.Background(), lease)
	expect(t, err, domaincore.ErrIdentityUnavailable)
	if h != nil {
		t.Fatal("core-only runtime bypassed identity guard")
	}
}

func TestDeviceRuntimePasswordChangeRevokesHandleWithoutChangingIdentity(t *testing.T) {
	r, _, req, _ := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	h := openDevice(t, r, lease)
	wrong := unlockRequest(testSecret(t, "wrong-password"), secretmodel.ScopeInstance)
	_, err := r.InstanceLocker().Unseal(context.Background(), testInstance, wrong)
	expect(t, err, domaincore.ErrSecretAuthentication)
	_, err = h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	expect(t, err, nil) // Failed reauthentication preserves a valid old grant.
	newPassword := testSecret(t, "CANARY-new-instance-password")
	_, err = r.PasswordChanges().ChangeInstancePassword(context.Background(), testInstance, secretmodel.PasswordChangeRequest{OperationID: "change-device-runtime", OldPassword: req.Password, NewPassword: newPassword})
	expect(t, err, nil)
	got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	noDeviceSignature(t, got, err)
	_, err = r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
	expect(t, err, domaincore.ErrSecretAuthentication)
	reopened := openDevice(t, r, unsealRuntime(t, r, newPassword))
	if reopened.Identity() != h.Identity() {
		t.Fatal("password change replaced Device identity")
	}
	_, err = reopened.SignPeerEnvelope(context.Background(), deviceMessage(reopened.Identity()))
	expect(t, err, nil)
}

func TestDeviceOpenBoundsConstructionAndRevocationCancelsPreflight(t *testing.T) {
	r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	base := r.identity.store
	checked := false
	r.identity.store = uowFunc(func(ctx context.Context, _ func(storageports.TxPorts) error) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 30*time.Second {
			t.Fatal("Open construction has no bounded deadline")
		}
		checked = true
		return domaincore.ErrStorageUnavailable
	})
	h, err := r.Devices().Open(context.Background(), lease)
	expect(t, err, domaincore.ErrStorageUnavailable)
	if !checked || h != nil {
		t.Fatal("failed construction returned capability")
	}
	r.identity.store = base
	h = openDevice(t, r, lease)
	r.identity.store = uowFunc(func(context.Context, func(storageports.TxPorts) error) error {
		return domaincore.ErrStorageUnavailable
	})
	signed, signErr := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	expect(t, signErr, domaincore.ErrStorageUnavailable)
	noDeviceSignature(t, signed, signErr)
	entered := make(chan struct{})
	r.identity.store = uowFunc(func(ctx context.Context, _ func(storageports.TxPorts) error) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		signed identitymodel.SignedPeerEnvelope
		err    error
	}
	done := make(chan result, 1)
	go func() { v, e := h.SignPeerEnvelope(ctx, deviceMessage(h.Identity())); done <- result{v, e} }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("preflight not entered")
	}
	h.Destroy()
	select {
	case out := <-done:
		noDeviceSignature(t, out.signed, out.err)
	case <-time.After(time.Second):
		t.Fatal("revocation did not cancel preflight")
	}
	r.identity.store = base
}
