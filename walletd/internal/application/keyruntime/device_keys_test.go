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
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func deviceRuntimeFixture(t *testing.T, real bool, role domaincore.NodeRole) (*KeyRuntime, *sqlite.Store, identitymodel.InstanceIdentityInitRequest, identitymodel.InstanceIdentityInitResult) {
	t.Helper()
	r, store, req, result, _ := deviceRuntimeFixtureWithOptions(t, real, role)
	return r, store, req, result
}

func deviceRuntimeFixtureWithOptions(t *testing.T, real bool, role domaincore.NodeRole) (*KeyRuntime, *sqlite.Store, identitymodel.InstanceIdentityInitRequest, identitymodel.InstanceIdentityInitResult, sqlite.Options) {
	t.Helper()
	store, opts := emptyInitStore(t)
	s := identityInitializer(t, store, !real)
	req := identityInitRequest(t, s)
	req.Intent.NodeRole = role
	signInit(t, s, &req, 51)
	result, err := s.Initialize(context.Background(), req)
	expect(t, err, nil)
	r, err := NewIdentityKeyRuntime(store, entropy.System{}, s.deriver, s.protectors, s.cipher, s.intentCodec, s.signatures, runtimeOptions(), role)
	expect(t, err, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	return r, store, req, result, opts
}

func deviceMessage(info identitymodel.DeviceIdentity) identitymodel.PeerEnvelope {
	return identitymodel.PeerEnvelope{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainPeerEnvelope, Environment: info.Environment, Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: "peer-instance"}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: info.KeyID, CredentialVersion: info.CredentialVersion, BodyType: "pairing.claim.v1", BodyHash: identitymodel.MessageDigest{1}}, SenderInstanceID: info.InstanceID, SenderDeviceID: info.DeviceID(), SenderRole: info.NodeRole, Replay: identitymodel.SessionReplay{MessageID: "message-1", SessionID: "session-1", Sequence: 1, IssuedAt: 1700000000000, Expiry: 1700000060000}, Request: identitymodel.RequestBinding{RequestID: "request-1", IdempotencyKey: "retry-1"}}
}

func openDevice(t *testing.T, r *KeyRuntime, lease secretmodel.InstanceUnlockLease) identitymodel.DeviceKeyHandle {
	t.Helper()
	h, err := r.Devices().Open(context.Background(), lease)
	expect(t, err, nil)
	t.Cleanup(h.Destroy)
	return h
}

func noDeviceSignature(t *testing.T, result identitymodel.SignedPeerEnvelope, err error) {
	t.Helper()
	if err == nil || result != (identitymodel.SignedPeerEnvelope{}) {
		t.Fatal("rejected signing released a result")
	}
	if strings.Contains(err.Error(), "CANARY") {
		t.Fatal("raw signing error escaped")
	}
}

func TestDeviceRuntimeRealUnsealSignAndWalletIsolation(t *testing.T) {
	r, store, req, initialized := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
	ctx := context.Background()
	seedServiceWallet(t, store, walletRef("a"), domaincore.WalletLocalHD)
	_, err := r.Wallets().Create(ctx, walletRef("a"), secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: req.Password})
	expect(t, err, nil)
	forged := secretmodel.InstanceUnlockLease{InstanceID: testInstance, Token: [32]byte{1}}
	h, err := r.Devices().Open(ctx, forged)
	expect(t, err, domaincore.ErrInstanceSealed)
	if h != nil {
		t.Fatal("sealed handle")
	}
	bad, err := r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(testSecret(t, "wrong-password"), secretmodel.ScopeInstance))
	expect(t, err, domaincore.ErrSecretAuthentication)
	if bad != (secretmodel.InstanceUnlockLease{}) {
		t.Fatal("wrong password produced lease")
	}
	status, err := r.InstanceLocker().Status(ctx, testInstance)
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("bad password unsealed instance")
	}
	lease := unsealRuntime(t, r, req.Password)
	status, err = r.WalletLocker().Status(ctx, walletRef("a"))
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("unseal unlocked WDK")
	}
	h = openDevice(t, r, lease)
	info := h.Identity()
	live, err := r.LiveDeviceIdentity(ctx, lease)
	expect(t, err, nil)
	if live != info {
		t.Fatal("round identity differs from device signing identity")
	}
	_, err = r.LiveDeviceIdentity(ctx, forged)
	expect(t, err, domaincore.ErrInstanceSealed)
	if info.PublicKey != initialized.Identity.DevicePublicKey || info.KeyID != initialized.Identity.DeviceKeyID || info.CredentialVersion != 1 || len(info.DeviceID()) != 64 {
		t.Fatal("incorrect bound device")
	}
	message := deviceMessage(info)
	// Open/sign use the authenticated cache, not a retained password.
	req.Password.Destroy()
	for range 24 {
		signed, e := h.SignPeerEnvelope(ctx, message)
		expect(t, e, nil)
		expect(t, r.identity.signatures.VerifyPeerEnvelope(ctx, info.PublicKey, signed), nil)
	}
	if deadline, ok := h.(*deviceKeyHandle).life.ctx.Deadline(); !ok || time.Until(deadline) > 30*time.Second {
		t.Fatal("unbounded device handle")
	}
	if _, err = json.Marshal(struct{ Handle identitymodel.DeviceKeyHandle }{h}); !errors.Is(err, domaincore.ErrSecretEncoding) {
		t.Fatal("device handle serialized")
	}
	var encoded bytes.Buffer
	if err = gob.NewEncoder(&encoded).Encode(h); err == nil {
		t.Fatal("gob exported capability")
	}
	if text := fmt.Sprintf("%+v", h); text != "[REDACTED DEVICE KEY HANDLE]" {
		t.Fatal("handle formatting not redacted")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "handle", h)
	if !strings.Contains(logs.String(), "REDACTED DEVICE KEY HANDLE") {
		t.Fatal("handle log not redacted")
	}
	h.Destroy()
	signed, err := h.SignPeerEnvelope(ctx, message)
	noDeviceSignature(t, signed, err)
	// Destroying one handle does not revoke the instance lease.
	other := openDevice(t, r, lease)
	signed, err = other.SignPeerEnvelope(ctx, message)
	expect(t, err, nil)
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	signed, err = other.SignPeerEnvelope(ctx, message)
	noDeviceSignature(t, signed, err)
	_, err = r.Devices().Open(ctx, lease)
	expect(t, err, domaincore.ErrInstanceSealed)
	_, err = r.WalletLocker().Unlock(ctx, walletRef("a"), unlockRequest(testSecret(t, "some-password"), secretmodel.ScopeWallet))
	expect(t, err, domaincore.ErrInstanceSealed)
}

func TestRoundIdentityRequiresDevicePurpose(t *testing.T) {
	r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RolePolicy)
	ctx := context.Background()
	q := unlockRequest(req.Password, secretmodel.ScopeInstance)
	q.Policy.Purposes = []secretmodel.SecretPurpose{secretmodel.PurposeInstanceAuthentication}
	lease, err := r.InstanceLocker().Unseal(ctx, testInstance, q)
	expect(t, err, nil)
	id, err := r.LiveDeviceIdentity(ctx, lease)
	expect(t, err, domaincore.ErrInvalidLease)
	if id != (identitymodel.DeviceIdentity{}) {
		t.Fatal("unapproved device purpose returned an identity")
	}
}

func TestDeviceSigningBindsEveryLocalIdentityField(t *testing.T) {
	r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RolePolicy)
	lease := unsealRuntime(t, r, req.Password)
	h := openDevice(t, r, lease)
	for _, mutate := range []func(*identitymodel.PeerEnvelope){
		func(m *identitymodel.PeerEnvelope) { m.SenderInstanceID = "impostor" }, func(m *identitymodel.PeerEnvelope) { m.SenderDeviceID = "impostor" }, func(m *identitymodel.PeerEnvelope) { m.SenderRole = domaincore.RoleLocal }, func(m *identitymodel.PeerEnvelope) { m.Header.Environment = "other" }, func(m *identitymodel.PeerEnvelope) { m.Header.KeyID[0] ^= 1 }, func(m *identitymodel.PeerEnvelope) { m.Header.CredentialVersion++ },
	} {
		m := deviceMessage(h.Identity())
		mutate(&m)
		got, err := h.SignPeerEnvelope(context.Background(), m)
		noDeviceSignature(t, got, err)
	}
	got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	expect(t, err, nil)
	expect(t, r.identity.signatures.VerifyPeerEnvelope(context.Background(), h.Identity().PublicKey, got), nil)
	// A lease restricted to mTLS does not authorize Device signing.
	q := unlockRequest(req.Password, secretmodel.ScopeInstance)
	q.Policy.Purposes = []secretmodel.SecretPurpose{secretmodel.PurposeMTLS}
	limited, err := r.InstanceLocker().Unseal(context.Background(), testInstance, q)
	expect(t, err, nil)
	no, err := r.Devices().Open(context.Background(), limited)
	expect(t, err, domaincore.ErrInvalidLease)
	if no != nil {
		t.Fatal("purpose escalation")
	}
}

func TestDeviceRuntimeRejectsCorruptIdentityBeforePublishing(t *testing.T) {
	for _, kind := range []string{"missing-device", "missing-audit", "swapped", "wrong-public", "wrong-body", "wrong-role", "late-change"} {
		t.Run(kind, func(t *testing.T) {
			r, store, req, record := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			switch kind {
			case "missing-device", "missing-audit":
				ref := record.Identity.DeviceSecret()
				if kind == "missing-audit" {
					ref = record.Identity.AuditSecret()
				}
				expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.Secrets().Delete(tx.Context(), ref, 1) }), nil)
			case "wrong-role":
				r.identity.role = domaincore.RolePolicy
			case "late-change":
				r.instances.entropy = entropyFunc(func(raw []byte) (int, error) {
					expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
						return tx.Secrets().Delete(tx.Context(), record.Identity.DeviceSecret(), 1)
					}), nil)
					return (entropy.System{}).Read(raw)
				})
			default:
				r.identity.store = uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
					return store.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return fn(identityCorruptTx{tx, kind}) })
				})
			}
			lease, err := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
			if err == nil || lease != (secretmodel.InstanceUnlockLease{}) {
				t.Fatal("corrupt identity unlocked")
			}
			status, err := r.InstanceLocker().Status(context.Background(), testInstance)
			expect(t, err, nil)
			if status.Unlocked {
				t.Fatal("failed validation published grant")
			}
		})
	}
}

func TestDeviceRuntimeChangedIdentityRevokesInstanceAndWallet(t *testing.T) {
	r, store, req, record := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
	seedServiceWallet(t, store, walletRef("a"), domaincore.WalletLocalHD)
	_, err := r.Wallets().Create(context.Background(), walletRef("a"), secretmodel.WalletKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: req.Password})
	expect(t, err, nil)
	lease := unsealRuntime(t, r, req.Password)
	wallet := unlockWallet(t, r, req.Password, walletRef("a"))
	h := openDevice(t, r, lease)
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		return tx.Secrets().Delete(tx.Context(), record.Identity.AuditSecret(), 1)
	}), nil)
	if _, err := r.LiveDeviceIdentity(context.Background(), lease); err == nil {
		t.Fatal("changed durable checkpoint accepted by round liveness check")
	}
	got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	noDeviceSignature(t, got, err)
	_, err = r.Wallets().Open(context.Background(), wallet.Ref, wallet)
	if err == nil {
		t.Fatal("stale identity retained wallet access")
	}
	status, err := r.InstanceLocker().Status(context.Background(), testInstance)
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("identity failure did not seal instance")
	}
}

func TestDeviceRuntimeLeaseReplacementExpiryAndClose(t *testing.T) {
	for _, action := range []string{"replace", "expire", "context", "close"} {
		t.Run(action, func(t *testing.T) {
			r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			q := unlockRequest(req.Password, secretmodel.ScopeInstance)
			if action == "expire" {
				q.Policy.Duration = time.Second
			}
			lease, err := r.InstanceLocker().Unseal(context.Background(), testInstance, q)
			expect(t, err, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h, err := r.Devices().Open(ctx, lease)
			expect(t, err, nil)
			defer h.Destroy()
			switch action {
			case "replace":
				_ = unsealRuntime(t, r, req.Password)
			case "expire":
				select {
				case <-h.(*deviceKeyHandle).life.ctx.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("lease did not expire")
				}
			case "context":
				cancel()
			case "close":
				closeRuntime(t, r)
			}
			if _, err := r.LiveDeviceIdentity(ctx, lease); err == nil {
				t.Fatal("stale round identity")
			}
			got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
			noDeviceSignature(t, got, err)
		})
	}
}

type deviceSignatureProbe struct {
	protocolports.IdentitySignatures
	sign func(context.Context, secretmodel.SecretBytes, identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error)
}

func (p deviceSignatureProbe) SignPeerEnvelope(c context.Context, k secretmodel.SecretBytes, m identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error) {
	return p.sign(c, k, m)
}

func TestDeviceSealDrainsInFlightSeedAndSuppressesLateSignature(t *testing.T) {
	r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	h := openDevice(t, r, lease)
	base := r.identity.signatures
	entered, release := make(chan struct{}), make(chan struct{})
	var retained secretmodel.SecretBytes
	r.identity.signatures = deviceSignatureProbe{IdentitySignatures: base, sign: func(ctx context.Context, seed secretmodel.SecretBytes, m identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error) {
		retained = seed
		signed, err := base.SignPeerEnvelope(ctx, seed, m)
		if err != nil {
			return signed, err
		}
		_ = seed.Use(func([]byte) error { close(entered); <-release; return nil })
		return signed, nil // Deliberately ignore cancellation to test the outer gate.
	}}
	type result struct {
		signed identitymodel.SignedPeerEnvelope
		err    error
	}
	done := make(chan result, 1)
	go func() {
		v, e := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
		done <- result{v, e}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("signer not entered")
	}
	// Same-handle overlap must fail without destroying the first operation.
	got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	expect(t, err, domaincore.ErrSecretInUse)
	noDeviceSignature(t, got, err)
	sealCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	expect(t, r.InstanceLocker().Seal(sealCtx, testInstance), context.DeadlineExceeded)
	if retained.Len() != 0 {
		t.Fatal("seed not revoked")
	}
	select {
	case <-retained.Cleared():
		t.Fatal("active seed cleared too early")
	default:
	}
	close(release)
	out := <-done
	noDeviceSignature(t, out.signed, out.err)
	expect(t, r.InstanceLocker().Seal(context.Background(), testInstance), nil)
	select {
	case <-retained.Cleared():
	default:
		t.Fatal("Seal returned before seed cleared")
	}
}

func TestDeviceSigningFailureClearsSeedAndErrors(t *testing.T) {
	for _, kind := range []string{"error", "panic"} {
		t.Run(kind, func(t *testing.T) {
			r, _, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			h := openDevice(t, r, unsealRuntime(t, r, req.Password))
			var retained secretmodel.SecretBytes
			r.identity.signatures = deviceSignatureProbe{IdentitySignatures: r.identity.signatures, sign: func(_ context.Context, s secretmodel.SecretBytes, _ identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error) {
				retained = s
				if kind == "panic" {
					panic("device signing panic")
				}
				return identitymodel.SignedPeerEnvelope{Signature: identitymodel.MessageSignature{1}}, errors.New("CANARY-signature")
			}}
			func() {
				if kind == "panic" {
					defer func() {
						if recover() != "device signing panic" {
							t.Fatal("missing panic")
						}
					}()
				}
				got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
				noDeviceSignature(t, got, err)
			}()
			if retained.Len() != 0 {
				t.Fatal("signature seed retained")
			}
		})
	}
}
