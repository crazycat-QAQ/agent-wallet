package envelopecipher

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"golang.org/x/crypto/chacha20poly1305"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

// This is only a test Handle. It does not implement production Lease/cache
// authorization, which belongs to the later KeyService/Locker steps.
type testHandle struct {
	secretmodel.SecretBytes
	binding  secretmodel.DataKeyContext
	active   bool
	calls    int
	last     secretmodel.SecretBytes
	override func(secretmodel.SecretPurpose) (secretmodel.SecretBytes, error)
}

func (h *testHandle) Scope() secretmodel.SecretScope { return h.binding.Scope }

func (h *testHandle) KeyVersion() secretmodel.DataKeyVersion { return h.binding.DataKeyVersion }

func (h *testHandle) Destroy() { h.active = false; h.SecretBytes.Destroy() }

func (h *testHandle) Derive(p secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
	h.calls++
	if !h.active {
		return secretmodel.SecretBytes{}, domaincore.ErrSecretDestroyed
	}
	var err error
	if h.override != nil {
		h.last, err = h.override(p)
	} else {
		h.last, err = (keyderivation.HKDFSHA256{}).Derive(h.SecretBytes, h.binding, p)
	}
	return h.last, err
}

func aadFor(wallet bool) secretmodel.SecretAAD {
	a := secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}, Type: secretmodel.SecretDeviceAudit, LogicalKey: "primary"}, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, EnvelopeVersion: secretmodel.EnvelopeV1}
	if wallet {
		a.Secret.Scope.Kind = secretmodel.ScopeWallet
		a.Secret.Scope.WalletID = "wallet-1"
		a.Secret.Type = secretmodel.SecretSeed
		a.KeyRef = "key-1"
	}
	return a
}

func newHandle(t testing.TB, a secretmodel.SecretAAD) *testHandle {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	k, err := secretmodel.NewSecretBytes(raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := &testHandle{SecretBytes: k, binding: secretmodel.DataKeyContext{Scope: a.Secret.Scope, Environment: a.Environment, NodeRole: a.NodeRole, DataKeyVersion: a.DataKeyVersion}, active: true}
	t.Cleanup(h.Destroy)
	return h
}

func secret(t testing.TB, b []byte) secretmodel.SecretBytes {
	t.Helper()
	s, err := secretmodel.NewSecretBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Destroy)
	return s
}

func wantError(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func assertPlain(t testing.TB, s secretmodel.SecretBytes, want []byte) {
	t.Helper()
	wantError(t, s.Use(func(b []byte) error {
		if !bytes.Equal(b, want) {
			t.Fatal("plaintext mismatch")
		}
		return nil
	}), nil)
}

type entropyFunc func([]byte) (int, error)

func (f entropyFunc) Read(p []byte) (int, error) { return f(p) }

func fixedEngine() engine {
	return engine{entropyFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = byte(i)
		}
		return len(p), nil
	}), chacha20poly1305.NewX}
}

func TestEnvelopeRoundTripAndFreshNonce(t *testing.T) {
	for _, wallet := range []bool{false, true} {
		a := aadFor(wallet)
		h := newHandle(t, a)
		value := []byte("CANARY-SECRET-PAYLOAD-43d2")
		p := secret(t, value)
		c := XChaCha20Poly1305{}
		one, err := c.Encrypt(context.Background(), p, a, h)
		wantError(t, err, nil)
		wantError(t, one.Validate(), nil)
		two, err := c.Encrypt(context.Background(), p, a, h)
		wantError(t, err, nil)
		if bytes.Equal(one.Nonce, two.Nonce) || bytes.Equal(one.Ciphertext, two.Ciphertext) {
			t.Fatal("repeated encryption reused nonce/ciphertext")
		}
		if bytes.Contains(one.Ciphertext, value) || len(one.Nonce) != 24 || len(one.Ciphertext) != len(value)+16 {
			t.Fatal("invalid envelope output")
		}
		copyBefore := one.Clone()
		out, err := c.Decrypt(context.Background(), one, a, h)
		wantError(t, err, nil)
		assertPlain(t, out, value)
		out.Destroy()
		if !reflect.DeepEqual(one, copyBefore) {
			t.Fatal("decrypt mutated caller envelope")
		}
		assertPlain(t, p, value)
		if h.SecretBytes.Len() != 32 || !h.active || h.last.Len() != 0 {
			t.Fatal("caller ownership or derived cleanup violated")
		}
	}
}

func TestEveryEnvelopeComponentIsChecked(t *testing.T) {
	a := aadFor(true)
	h := newHandle(t, a)
	p := secret(t, []byte("test payload"))
	c := fixedEngine()
	original, err := c.encrypt(context.Background(), p, a, h)
	wantError(t, err, nil)
	for name, change := range map[string]func(*secretmodel.EncryptedSecretEnvelope){
		"ciphertext":  func(e *secretmodel.EncryptedSecretEnvelope) { e.Ciphertext[0] ^= 1 },
		"tag":         func(e *secretmodel.EncryptedSecretEnvelope) { e.Ciphertext[len(e.Ciphertext)-1] ^= 1 },
		"nonce":       func(e *secretmodel.EncryptedSecretEnvelope) { e.Nonce[0] ^= 1 },
		"hash":        func(e *secretmodel.EncryptedSecretEnvelope) { e.AADHash[0] ^= 1 },
		"purpose":     func(e *secretmodel.EncryptedSecretEnvelope) { e.Purpose = secretmodel.PurposeMnemonic },
		"key-version": func(e *secretmodel.EncryptedSecretEnvelope) { e.DataKeyVersion = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := original.Clone()
			change(&e)
			out, err := c.decrypt(context.Background(), e, a, h)
			wantError(t, err, domaincore.ErrSecretAuthentication)
			if out.Len() != 0 {
				t.Fatal("authentication failure released plaintext")
			}
		})
	}
	for name, change := range map[string]func(*secretmodel.EncryptedSecretEnvelope){
		"short-nonce": func(e *secretmodel.EncryptedSecretEnvelope) { e.Nonce = e.Nonce[:23] },
		"long-nonce":  func(e *secretmodel.EncryptedSecretEnvelope) { e.Nonce = append(e.Nonce, 0) },
		"tag-only":    func(e *secretmodel.EncryptedSecretEnvelope) { e.Ciphertext = e.Ciphertext[:16] },
		"oversize": func(e *secretmodel.EncryptedSecretEnvelope) {
			e.Ciphertext = make([]byte, secretmodel.MaxSecretBytes+secretmodel.EnvelopeTagBytes+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := original.Clone()
			change(&e)
			calls := h.calls
			out, err := c.decrypt(context.Background(), e, a, h)
			wantError(t, err, domaincore.ErrInvalidEnvelope)
			if out.Len() != 0 || h.calls != calls {
				t.Fatal("malformed envelope reached key derivation")
			}
		})
	}
	for _, version := range []bool{false, true} {
		e := original.Clone()
		if version {
			e.EnvelopeVersion = 2
		} else {
			e.CipherAlgorithm = "aes-gcm"
		}
		out, err := c.decrypt(context.Background(), e, a, h)
		wantError(t, err, domaincore.ErrUnsupportedEnvelope)
		if out.Len() != 0 {
			t.Fatal("unsupported envelope returned plaintext")
		}
	}
	wrong := newHandle(t, a)
	wantError(t, wrong.SecretBytes.Use(func(b []byte) error { b[0] ^= 1; return nil }), nil)
	out, err := c.decrypt(context.Background(), original, a, wrong)
	wantError(t, err, domaincore.ErrSecretAuthentication)
	if out.Len() != 0 {
		t.Fatal("wrong key returned plaintext")
	}
}

func TestAADTamperingFailsEvenWithRecomputedStoredHash(t *testing.T) {
	for _, wallet := range []bool{false, true} {
		a := aadFor(wallet)
		h := newHandle(t, a)
		c := fixedEngine()
		e, err := c.encrypt(context.Background(), secret(t, []byte("private")), a, h)
		wantError(t, err, nil)
		changes := map[string]func(*secretmodel.SecretAAD){
			"environment": func(a *secretmodel.SecretAAD) { a.Environment = "prod" },
			"instance":    func(a *secretmodel.SecretAAD) { a.Secret.Scope.InstanceID = "instance-2" },
			"role":        func(a *secretmodel.SecretAAD) { a.NodeRole = domaincore.RolePolicy },
			"logical-key": func(a *secretmodel.SecretAAD) { a.Secret.LogicalKey = "other" },
			"version":     func(a *secretmodel.SecretAAD) { a.DataKeyVersion = 2 },
		}
		if wallet {
			changes["wallet"] = func(a *secretmodel.SecretAAD) { a.Secret.Scope.WalletID = "wallet-2" }
			changes["key-ref"] = func(a *secretmodel.SecretAAD) { a.KeyRef = "key-2" }
			changes["purpose"] = func(a *secretmodel.SecretAAD) { a.Secret.Type = secretmodel.SecretMnemonic }
		} else {
			changes["purpose"] = func(a *secretmodel.SecretAAD) { a.Secret.Type = secretmodel.SecretMTLS }
		}
		for name, change := range changes {
			t.Run(fmt.Sprintf("wallet=%t/%s", wallet, name), func(t *testing.T) {
				next := a
				change(&next)
				other := newHandle(t, next)
				copy := e.Clone()
				_, hash, err := prepare(context.Background(), next, other)
				wantError(t, err, nil)
				copy.AADHash = hash
				copy.Purpose = next.Secret.Type.Purpose()
				copy.DataKeyVersion = next.DataKeyVersion
				out, err := c.decrypt(context.Background(), copy, next, other)
				wantError(t, err, domaincore.ErrSecretAuthentication)
				if out.Len() != 0 {
					t.Fatal("stored hash bypassed AEAD")
				}
			})
		}
	}
	a := aadFor(true)
	a.Secret.Type = secretmodel.SecretMPCConfig
	a.ActiveConfigID = "config-1"
	h := newHandle(t, a)
	c := fixedEngine()
	e, err := c.encrypt(context.Background(), secret(t, []byte("mpc fixture")), a, h)
	wantError(t, err, nil)
	a.ActiveConfigID = "config-2"
	_, e.AADHash, err = prepare(context.Background(), a, h)
	wantError(t, err, nil)
	out, err := c.decrypt(context.Background(), e, a, h)
	wantError(t, err, domaincore.ErrSecretAuthentication)
	if out.Len() != 0 {
		t.Fatal("MPC context substitution succeeded")
	}
	instance := aadFor(false)
	instanceHandle := newHandle(t, instance)
	_, err = c.decrypt(context.Background(), e, a, instanceHandle)
	wantError(t, err, domaincore.ErrScopeMismatch)
}

func TestFailureAndCancellationNeverReturnMaterial(t *testing.T) {
	a := aadFor(true)
	h := newHandle(t, a)
	p := secret(t, []byte("CANARY-PAYLOAD"))
	c := fixedEngine()
	e, err := c.encrypt(context.Background(), p, a, h)
	wantError(t, err, nil)
	var typedNil *testHandle
	for _, key := range []secretmodel.DataKeyHandle{nil, typedNil} {
		_, err = c.encrypt(context.Background(), p, a, key)
		wantError(t, err, domaincore.ErrInvalidArgument)
	}
	_, err = c.encrypt(nil, p, a, h)
	wantError(t, err, domaincore.ErrInvalidArgument)
	_, err = c.decrypt(nil, e, a, h)
	wantError(t, err, domaincore.ErrInvalidArgument)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.encrypt(ctx, p, a, h)
	wantError(t, err, context.Canceled)
	out, err := c.decrypt(ctx, e, a, h)
	wantError(t, err, context.Canceled)
	if out.Len() != 0 {
		t.Fatal("canceled decrypt returned plaintext")
	}
	for _, n := range []int{0, 23, 25, 24} {
		var borrowed []byte
		bad := engine{entropyFunc(func(b []byte) (int, error) {
			borrowed = b
			copy(b, "CANARY-RANDOM")
			if n == 24 {
				return n, errors.New("SECRET-CANARY-rng")
			}
			return n, nil
		}), chacha20poly1305.NewX}
		result, err := bad.encrypt(context.Background(), p, a, h)
		wantError(t, err, domaincore.ErrEntropyFailure)
		if !reflect.DeepEqual(result, secretmodel.EncryptedSecretEnvelope{}) || !bytes.Equal(borrowed, make([]byte, len(borrowed))) || h.last.Len() != 0 {
			t.Fatal("entropy failure left output/key")
		}
	}
	for _, kind := range []string{"short-key", "handle-error", "cancel-during-derive", "scope-change"} {
		t.Run(kind, func(t *testing.T) {
			h := newHandle(t, a)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.override = func(secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
				if kind == "cancel-during-derive" {
					cancel()
				}
				if kind == "scope-change" {
					h.binding.DataKeyVersion++
				}
				size := 32
				if kind == "short-key" {
					size = 31
				}
				b, err := secretmodel.NewSecretBytes(make([]byte, size))
				if err != nil {
					return b, err
				}
				if kind == "handle-error" {
					return b, errors.New("SECRET-CANARY-handle")
				}
				return b, nil
			}
			result, err := c.encrypt(ctx, p, a, h)
			want := error(domaincore.ErrKeyDerivation)
			if kind == "cancel-during-derive" {
				want = context.Canceled
			}
			if kind == "scope-change" {
				want = domaincore.ErrScopeMismatch
			}
			wantError(t, err, want)
			if !reflect.DeepEqual(result, secretmodel.EncryptedSecretEnvelope{}) || h.last.Len() != 0 || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("failed handle leaked data")
			}
		})
	}
	h.Destroy()
	_, err = c.decrypt(context.Background(), e, a, h)
	wantError(t, err, domaincore.ErrSecretDestroyed)
	_, err = c.encrypt(context.Background(), secretmodel.SecretBytes{}, a, newHandle(t, a))
	wantError(t, err, domaincore.ErrSecretDestroyed)
}

type interceptAEAD struct {
	cipher.AEAD
	seal func([]byte, []byte, []byte, []byte) []byte
	open func([]byte, []byte, []byte, []byte) ([]byte, error)
}

func (a interceptAEAD) Seal(d, n, p, b []byte) []byte {
	if a.seal != nil {
		return a.seal(d, n, p, b)
	}
	return a.AEAD.Seal(d, n, p, b)
}

func (a interceptAEAD) Open(d, n, c, b []byte) ([]byte, error) {
	if a.open != nil {
		return a.open(d, n, c, b)
	}
	return a.AEAD.Open(d, n, c, b)
}

func TestFullAADAndCleanupAfterPrimitiveReturns(t *testing.T) {
	a := aadFor(true)
	h := newHandle(t, a)
	p := secret(t, []byte("CANARY-PLAINTEXT"))
	c := fixedEngine()
	additional, _, err := prepare(context.Background(), a, h)
	wantError(t, err, nil)
	var observedAAD []byte
	c.newAEAD = func(k []byte) (cipher.AEAD, error) {
		real, err := chacha20poly1305.NewX(k)
		return interceptAEAD{AEAD: real, seal: func(d, n, p, b []byte) []byte { observedAAD = bytes.Clone(b); return real.Seal(d, n, p, b) }}, err
	}
	e, err := c.encrypt(context.Background(), p, a, h)
	wantError(t, err, nil)
	if !bytes.Equal(observedAAD, additional) || len(observedAAD) == 32 {
		t.Fatal("cipher did not authenticate full canonical AAD")
	}
	for _, kind := range []string{"auth-error", "cancel-and-auth-error", "cancel-after-open", "destroy-after-open"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var work, returned []byte
			c.newAEAD = func(k []byte) (cipher.AEAD, error) {
				real, err := chacha20poly1305.NewX(k)
				return interceptAEAD{AEAD: real, open: func(d, n, ct, b []byte) ([]byte, error) {
					if !bytes.Equal(b, additional) {
						t.Fatal("decrypt AAD differs")
					}
					work = d[:cap(d)]
					if kind == "auth-error" || kind == "cancel-and-auth-error" {
						if kind == "cancel-and-auth-error" {
							cancel()
						}
						copy(work, "CANARY")
						returned = []byte("CANARY-ERROR-PLAINTEXT")
						return returned, errors.New("SECRET-CANARY-auth")
					}
					returned, err = real.Open(d, n, ct, b)
					if kind == "cancel-after-open" {
						cancel()
					} else {
						h.last.Destroy()
					}
					return returned, err
				}}, err
			}
			out, err := c.decrypt(ctx, e, a, h)
			want := error(domaincore.ErrSecretAuthentication)
			if kind == "cancel-after-open" || kind == "cancel-and-auth-error" {
				want = context.Canceled
			}
			if kind == "destroy-after-open" {
				want = domaincore.ErrSecretDestroyed
			}
			wantError(t, err, want)
			if out.Len() != 0 || !bytes.Equal(work, make([]byte, len(work))) || !bytes.Equal(returned, make([]byte, len(returned))) || h.last.Len() != 0 {
				t.Fatal("failed decrypt retained material")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sealed []byte
	c.newAEAD = func(k []byte) (cipher.AEAD, error) {
		real, err := chacha20poly1305.NewX(k)
		return interceptAEAD{AEAD: real, seal: func(d, n, p, b []byte) []byte { sealed = real.Seal(d, n, p, b); cancel(); return sealed }}, err
	}
	result, err := c.encrypt(ctx, p, a, h)
	wantError(t, err, context.Canceled)
	if !reflect.DeepEqual(result, secretmodel.EncryptedSecretEnvelope{}) || !bytes.Equal(sealed, make([]byte, len(sealed))) {
		t.Fatal("canceled encrypt returned output")
	}
	c.newAEAD = func([]byte) (cipher.AEAD, error) { return nil, errors.New("SECRET-CANARY-cipher") }
	_, err = c.encrypt(context.Background(), p, a, h)
	wantError(t, err, domaincore.ErrSecretCipher)
	if h.last.Len() != 0 {
		t.Fatal("constructor failure retained derived key")
	}
}

func TestMaximumPlaintextAndEnvelopeRedaction(t *testing.T) {
	a := aadFor(false)
	h := newHandle(t, a)
	raw := bytes.Repeat([]byte{0x93}, secretmodel.MaxSecretBytes)
	defer clear(raw)
	p := secret(t, raw)
	c := XChaCha20Poly1305{}
	e, err := c.Encrypt(context.Background(), p, a, h)
	wantError(t, err, nil)
	out, err := c.Decrypt(context.Background(), e, a, h)
	wantError(t, err, nil)
	assertPlain(t, out, raw)
	out.Destroy()
	if fmt.Sprintf("%#v", e) != "[REDACTED ENVELOPE]" {
		t.Fatal("envelope formatting leaked payload")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("envelope", "value", e)
	if strings.Contains(logs.String(), "Ciphertext") {
		t.Fatal("envelope logged instead of redacted value")
	}
}

func TestPublishedXChaChaVector(t *testing.T) {
	// draft-irtf-cfrg-xchacha-01 A.3.1; also carried by the pinned Go module's
	// chacha20poly1305_vectors_test.go. This tests the selected primitive against
	// published bytes; production still constructs its own typed full AAD.
	decode := func(s string) []byte { b, err := hex.DecodeString(s); wantError(t, err, nil); return b }
	key := decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	defer clear(key)
	nonce := decode("404142434445464748494a4b4c4d4e4f5051525354555657")
	aad := decode("50515253c0c1c2c3c4c5c6c7")
	p := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := decode("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49")
	a, err := productionEngine().newAEAD(key)
	wantError(t, err, nil)
	if a.NonceSize() != secretmodel.EnvelopeNonceBytes || a.Overhead() != secretmodel.EnvelopeTagBytes || chacha20poly1305.KeySize != secretmodel.DataKeyBytes {
		t.Fatal("suite constants drifted")
	}
	if !bytes.Equal(a.Seal(nil, nonce, p, aad), want) {
		t.Fatal("published AEAD vector mismatch")
	}
	plain, err := a.Open(nil, nonce, want, aad)
	defer clear(plain)
	wantError(t, err, nil)
	if !bytes.Equal(plain, p) {
		t.Fatal("published decrypt vector mismatch")
	}
}

func FuzzCiphertextMutationNeverReleasesPlaintext(f *testing.F) {
	f.Add(uint32(0), byte(1))
	f.Add(uint32(15), byte(255))
	a := aadFor(true)
	c := fixedEngine()
	p := secret(f, []byte("fuzz secret payload"))
	h := newHandle(f, a)
	valid, err := c.encrypt(context.Background(), p, a, h)
	wantError(f, err, nil)
	f.Fuzz(func(t *testing.T, index uint32, mask byte) {
		if mask == 0 {
			return
		}
		e := valid.Clone()
		e.Ciphertext[int(index)%len(e.Ciphertext)] ^= mask
		h := newHandle(t, a)
		out, err := c.decrypt(context.Background(), e, a, h)
		wantError(t, err, domaincore.ErrSecretAuthentication)
		if out.Len() != 0 {
			t.Fatal("modified ciphertext released plaintext")
		}
	})
}
