//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

// Deliberately broken test dependencies retain an active Use after returning.
// Real adapters remain synchronous and never install these observation hooks.
type creationHoldingProtector struct {
	cryptoports.KeyProtector
	stage string
	hold  func(secretmodel.SecretBytes)
}

func (p creationHoldingProtector) WrapKey(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
	w, e := p.KeyProtector.WrapKey(c, k, q)
	if e == nil && p.stage == "wdk" {
		p.hold(k)
	}
	return w, e
}

func (p creationHoldingProtector) UnwrapKey(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
	k, e := p.KeyProtector.UnwrapKey(c, w, q)
	if e == nil && p.stage == "verified-wdk" {
		p.hold(k)
	}
	return k, e
}

type creationHoldingCipher struct {
	cryptoports.EnvelopeCipher
	stage string
	hold  func(secretmodel.SecretBytes)
}

func awaitCreationRevocation(t *testing.T, key secretmodel.SecretBytes) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for key.Len() != 0 {
		select {
		case <-deadline.C:
			t.Fatal("creation did not reach explicit secret destruction")
		case <-time.After(time.Millisecond):
		}
	}
}

func (c creationHoldingCipher) Encrypt(ctx context.Context, p secretmodel.SecretBytes, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	blob, e := c.EnvelopeCipher.Encrypt(ctx, p, a, h)
	if e != nil {
		return blob, e
	}
	if c.stage == "derived-key" && a.Secret.Type == secretmodel.SecretSeed {
		k, e := h.Derive(secretmodel.PurposeSeed)
		if e != nil {
			return blob, e
		}
		c.hold(k)
	} else if c.stage == "mnemonic" && a.Secret.Type == secretmodel.SecretMnemonic {
		c.hold(p)
	}
	return blob, nil
}

func (c creationHoldingCipher) Decrypt(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	p, err := c.EnvelopeCipher.Decrypt(ctx, e, a, h)
	if err == nil && a.Secret.Type == secretmodel.SecretSeed && (c.stage == "readback" || c.stage == "readback-error") {
		c.hold(p)
		if c.stage == "readback-error" {
			err = errors.New("private readback error must be sanitized")
		}
	}
	return p, err
}

func TestCreationSessionDrainsEveryOwnedSecretBeforeReleasingRuntime(t *testing.T) {
	for _, stage := range []string{"wdk", "verified-wdk", "derived-key", "mnemonic", "readback", "readback-error"} {
		t.Run(stage, func(t *testing.T) {
			ctx := context.Background()
			store, _ := serviceStore(t)
			r, e := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
			expect(t, e, nil)
			t.Cleanup(func() { closeRuntime(t, r) })
			pwd := testSecret(t, "CANARY-creation-lifecycle-password")
			_, e = r.Instances().Create(ctx, testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
			expect(t, e, nil)
			lease := unsealRuntime(t, r, pwd)
			finishers := make(chan func(), 1)
			var retained secretmodel.SecretBytes
			hold := func(k secretmodel.SecretBytes) { retained = k; finishers <- pausePurposeUse(t, k) }
			cipher := creationHoldingCipher{envelopecipher.XChaCha20Poly1305{}, stage, hold}
			a, e := NewWalletCreationRuntime(r, cipher)
			expect(t, e, nil)
			s, e := a.BeginCreation(ctx, walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "owned-drain", Lease: lease, Password: pwd})
			expect(t, e, nil)
			defer s.Close()
			private := s.(*walletCreationSession)
			private.protector = creationHoldingProtector{private.protector, stage, hold}
			m, e := (bip39mnemonic.Importer{}).Import(ctx, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
			expect(t, e, nil)
			defer m.Destroy()
			identity, e := (localhd.RootDeriver{}).RootIdentity(ctx, m.Seed)
			expect(t, e, nil)
			root := walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: walletmodel.RootKeyBinding{Ref: walletRef("drain-wallet"), KeyRef: "root"}, CreationID: "owned-drain", Kind: walletmodel.LocalHDImport, CreatedAt: time.Now().UTC()}, BackendID: walletmodel.LocalHDBackendID, Root: identity, Encoding: m.Encoding, DataKeyVersion: 1}
			returned := make(chan struct{})
			go func() { defer close(returned); defer s.Close(); _, _, _ = s.Encrypt(root, m) }()
			var finish func()
			select {
			case finish = <-finishers:
			case <-time.After(5 * time.Second):
				t.Fatal("intended secret boundary was not reached")
			}
			awaitCreationRevocation(t, retained)
			runtime.GC() // GC must neither revoke live borrows nor replace explicit clearing.
			s.Close()
			bounded, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
			expect(t, r.Close(bounded), context.DeadlineExceeded)
			cancel()
			r.cache.mu.Lock()
			borrows, inflight := r.cache.borrows, r.cache.inflight
			r.cache.mu.Unlock()
			if borrows != 1 || inflight != 1 {
				t.Fatal("runtime ownership escaped before the active buffer cleared")
			}
			select {
			case <-returned:
				t.Fatal("encryption returned before its owned secret drained")
			default:
			}
			finish() // Also asserts the exact borrowed backing buffer is zero.
			awaitApprovedClear(t, returned)
			expect(t, r.Close(ctx), nil)
			runtime.GC()
		})
	}
}

func TestCreationReplayDrainsUnwrappedWDK(t *testing.T) {
	f := newBackupFixture(t, true)
	r := f.r
	ctx := context.Background()
	s, e := f.creation.BeginCreation(ctx, walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "replay-drain", Lease: f.instanceLease, Password: f.password})
	expect(t, e, nil)
	defer s.Close()
	finishers := make(chan func(), 1)
	var retained secretmodel.SecretBytes
	private := s.(*walletCreationSession)
	private.protector = creationHoldingProtector{private.protector, "verified-wdk", func(k secretmodel.SecretBytes) { retained = k; finishers <- pausePurposeUse(t, k) }}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		defer s.Close()
		_ = s.AuthenticateExisting(f.candidate)
	}()
	var finish func()
	select {
	case finish = <-finishers:
	case <-time.After(5 * time.Second):
		t.Fatal("replay did not unwrap a WDK")
	}
	awaitCreationRevocation(t, retained)
	runtime.GC()
	s.Close()
	bounded, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	expect(t, r.Close(bounded), context.DeadlineExceeded)
	finish()
	awaitApprovedClear(t, returned)
	expect(t, r.Close(ctx), nil)
}
