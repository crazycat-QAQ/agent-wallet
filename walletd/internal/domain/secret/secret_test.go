package secret_test

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretBytesOwnsAndClearsSharedBuffer(t *testing.T) {
	input := []byte("private fixture")
	s, err := secretmodel.NewSecretBytes(input)
	wantError(t, err, nil)
	defer s.Destroy()
	input[0] = 'X'
	var borrowed []byte // Test-only observation of zeroing after the borrow ends.
	wantError(t, s.Use(func(data []byte) error {
		if string(data) != "private fixture" || len(data) != cap(data) {
			t.Fatal("input aliases owned buffer or borrow has spare capacity")
		}
		borrowed = data
		return nil
	}), nil)
	alias := s
	alias.Destroy()
	if s.Len() != 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("destroy did not clear owned bytes")
	}
	wantError(t, s.Use(func([]byte) error { t.Fatal("destroyed borrow ran"); return nil }), domaincore.ErrSecretDestroyed)
	s.Destroy()
	var zero secretmodel.SecretBytes
	zero.Destroy()
	wantError(t, zero.Use(nil), domaincore.ErrSecretDestroyed)
	_, err = secretmodel.NewSecretBytes(nil)
	wantError(t, err, domaincore.ErrInvalidArgument)
	_, err = secretmodel.NewSecretBytes(make([]byte, secretmodel.MaxSecretBytes+1))
	wantError(t, err, domaincore.ErrInvalidArgument)
}

func TestSecretBytesConcurrentRevocationAndPanic(t *testing.T) {
	s, err := secretmodel.NewSecretBytes([]byte("owned"))
	wantError(t, err, nil)
	started, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	done := make(chan error, 1)
	var observed []byte
	go func() { done <- s.Use(func(b []byte) error { observed = b; close(started); <-release; return nil }) }()
	<-started
	wantError(t, s.Use(func([]byte) error { return nil }), domaincore.ErrSecretInUse)
	s.Destroy() // Revoke immediately, but do not race-clear an active reader.
	wantError(t, s.Use(func([]byte) error { return nil }), domaincore.ErrSecretDestroyed)
	release <- struct{}{}
	wantError(t, <-done, domaincore.ErrSecretDestroyed)
	if !bytes.Equal(observed, make([]byte, len(observed))) {
		t.Fatal("deferred clear missing")
	}
	for _, panicInside := range []bool{false, true} {
		s, err := secretmodel.NewSecretBytes([]byte("owned"))
		wantError(t, err, nil)
		var held []byte
		func() {
			defer func() {
				if v := recover(); panicInside && v != "test panic" || !panicInside && v != nil {
					t.Fatalf("panic changed: %v", v)
				}
			}()
			err = s.Use(func(b []byte) error {
				held = b
				if panicInside {
					panic("test panic")
				}
				s.Destroy()
				return nil
			})
			if panicInside {
				t.Fatal("panic swallowed")
			}
			wantError(t, err, domaincore.ErrSecretDestroyed)
		}()
		if !bytes.Equal(held, make([]byte, len(held))) {
			t.Fatal("panic/reentrant destroy did not clear")
		}
		wantError(t, s.Use(func([]byte) error { return nil }), domaincore.ErrSecretDestroyed)
	}
}

func TestSecretRedactionAndSerialization(t *testing.T) {
	const canary = "SECRET-CANARY-9c54b135"
	s, err := secretmodel.NewSecretBytes([]byte(canary))
	wantError(t, err, nil)
	defer s.Destroy()
	envelope := secretmodel.EncryptedSecretEnvelope{Ciphertext: []byte(canary)}
	wrapped := secretmodel.WrappedKeyMaterial{Ciphertext: []byte(canary), KDFParameters: []byte(canary)}
	values := []any{s, &s, []secretmodel.SecretBytes{s}, envelope, &envelope, []secretmodel.EncryptedSecretEnvelope{envelope}, wrapped, map[string]secretmodel.WrappedKeyMaterial{"material": wrapped}, secretmodel.InstanceKeyEnvelope{WrappedIDK: wrapped}, secretmodel.WalletKeyEnvelope{WrappedWDK: wrapped}, domaincore.SecretErrorCode(canary)}
	assertSafe := func(output string) {
		t.Helper()
		for _, bad := range []string{canary, hex.EncodeToString([]byte(canary)), base64.StdEncoding.EncodeToString([]byte(canary))} {
			if strings.Contains(output, bad) {
				t.Fatal("secret/encoded material leaked")
			}
		}
	}
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
			assertSafe(fmt.Sprintf(verb, v))
		}
		var out bytes.Buffer
		slog.New(slog.NewJSONHandler(&out, nil)).Info("fixture", "value", v)
		assertSafe(out.String())
	}
	for _, v := range []any{s, &s, struct{ Secret secretmodel.SecretBytes }{s}, envelope, []secretmodel.EncryptedSecretEnvelope{envelope}, wrapped} {
		out, err := json.Marshal(v)
		if !errors.Is(err, domaincore.ErrSecretEncoding) || len(out) != 0 {
			t.Fatal("JSON accepted plaintext type")
		}
		assertSafe(err.Error())
	}
	var encoded bytes.Buffer
	if err := gob.NewEncoder(&encoded).Encode(s); err == nil {
		t.Fatal("gob accepted plaintext type")
	} else {
		assertSafe(err.Error())
	}
	assertSafe(encoded.String())
	for _, encode := range []func() ([]byte, error){s.MarshalText, s.MarshalBinary, s.GobEncode} {
		b, err := encode()
		wantError(t, err, domaincore.ErrSecretEncoding)
		if len(b) != 0 {
			t.Fatal("encoder returned bytes")
		}
	}
	var decoded secretmodel.SecretBytes
	for _, decode := range []func([]byte) error{decoded.UnmarshalJSON, decoded.UnmarshalText, decoded.UnmarshalBinary, decoded.GobDecode} {
		wantError(t, decode([]byte(canary)), domaincore.ErrSecretEncoding)
	}
	if decoded.Len() != 0 {
		t.Fatal("decoder materialized a secret")
	}
}

func secretAAD() secretmodel.SecretAAD {
	return secretmodel.SecretAAD{Secret: secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: "instance-1", WalletID: "wallet-1"}, Type: secretmodel.SecretSeed, LogicalKey: "primary"}, Environment: "test", NodeRole: domaincore.RoleLocal, KeyRef: "key-1", DataKeyVersion: 1, EnvelopeVersion: secretmodel.EnvelopeV1}
}

func TestSecretScopeAndPurposeBoundaries(t *testing.T) {
	a := secretAAD()
	wantError(t, a.Validate(), nil)
	for _, change := range []func(*secretmodel.SecretAAD){
		func(a *secretmodel.SecretAAD) { a.Secret.Scope.WalletID = "" },
		func(a *secretmodel.SecretAAD) { a.Secret.Scope.Kind = "unknown" },
		func(a *secretmodel.SecretAAD) { a.Secret.Type = "SECRET-CANARY" },
		func(a *secretmodel.SecretAAD) { a.ActiveConfigID = "not-an-mpc-config" },
		func(a *secretmodel.SecretAAD) { a.DataKeyVersion = 0 },
		func(a *secretmodel.SecretAAD) {
			a.DataKeyVersion = secretmodel.DataKeyVersion(domaincore.MaxVersion) + 1
		},
		func(a *secretmodel.SecretAAD) { a.Secret.LogicalKey = "../private" },
		func(a *secretmodel.SecretAAD) { a.KeyRef = "" },
	} {
		b := a
		change(&b)
		wantError(t, b.Validate(), domaincore.ErrInvalidArgument)
	}
	b := a
	b.EnvelopeVersion = 2
	wantError(t, b.Validate(), domaincore.ErrUnsupportedEnvelope)
	b = a
	b.Secret.Type = secretmodel.SecretDeviceAudit
	wantError(t, b.Validate(), domaincore.ErrScopeMismatch)
	b.Secret.Scope.Kind = secretmodel.ScopeInstance
	b.Secret.Scope.WalletID = ""
	b.KeyRef = ""
	wantError(t, b.Validate(), nil)
	b.KeyRef = "key-1"
	wantError(t, b.Validate(), domaincore.ErrScopeMismatch)
	b = a
	b.Secret.Type = secretmodel.SecretMPCConfig
	wantError(t, b.Validate(), domaincore.ErrInvalidArgument)
	b.ActiveConfigID = "config-1"
	wantError(t, b.Validate(), nil)
	seen := map[secretmodel.SecretPurpose]bool{}
	for _, kind := range []secretmodel.SecretType{secretmodel.SecretDeviceAudit, secretmodel.SecretMTLS, secretmodel.SecretInstanceAuthentication, secretmodel.SecretSeed, secretmodel.SecretMnemonic, secretmodel.SecretBIP39Passphrase, secretmodel.SecretMPCConfig, secretmodel.SecretRawTransaction} {
		p := kind.Purpose()
		if !p.Valid() || seen[p] {
			t.Fatal("missing/duplicate purpose")
		}
		seen[p] = true
	}
	if secretmodel.SecretPurpose("wallet/arbitrary/v1").Valid() {
		t.Fatal("arbitrary HKDF label accepted")
	}
	wrap := secretmodel.KeyWrapContext{Scope: a.Secret.Scope, Environment: a.Environment, NodeRole: a.NodeRole, DataKeyVersion: 1, ProtectorID: secretmodel.ProtectorPassword}
	wantError(t, wrap.Validate(), nil)
	wrap.Scope.WalletID = ""
	wantError(t, wrap.Validate(), domaincore.ErrInvalidArgument)
}

func wrappedFixture() secretmodel.WrappedKeyMaterial {
	parameters, _ := secretmodel.DefaultArgon2idParameters().MarshalBinary()
	return secretmodel.WrappedKeyMaterial{EnvelopeVersion: secretmodel.EnvelopeV1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: parameters, Salt: make([]byte, secretmodel.PasswordSaltBytes), Nonce: make([]byte, secretmodel.EnvelopeNonceBytes), Ciphertext: make([]byte, secretmodel.DataKeyBytes+secretmodel.EnvelopeTagBytes), ContextHash: [32]byte{1}}
}

func TestEnvelopeShapeDoesNotClaimCryptographicValidity(t *testing.T) {
	e := secretmodel.EncryptedSecretEnvelope{EnvelopeVersion: secretmodel.EnvelopeV1, CipherAlgorithm: secretmodel.CipherXChaCha20Poly1305, DataKeyVersion: 1, Purpose: secretmodel.PurposeSeed, Nonce: make([]byte, 24), Ciphertext: make([]byte, 17), AADHash: [32]byte{1}}
	wantError(t, e.Validate(), nil) // Dummy bytes pass shape only; no AEAD exists yet.
	for _, change := range []func(*secretmodel.EncryptedSecretEnvelope){func(e *secretmodel.EncryptedSecretEnvelope) { e.Nonce = e.Nonce[:23] }, func(e *secretmodel.EncryptedSecretEnvelope) { e.Ciphertext = e.Ciphertext[:16] }, func(e *secretmodel.EncryptedSecretEnvelope) { e.AADHash = [32]byte{} }, func(e *secretmodel.EncryptedSecretEnvelope) { e.Purpose = "unknown" }, func(e *secretmodel.EncryptedSecretEnvelope) { e.DataKeyVersion = 0 }} {
		b := e.Clone()
		change(&b)
		wantError(t, b.Validate(), domaincore.ErrInvalidEnvelope)
	}
	b := e.Clone()
	b.CipherAlgorithm = "aes-gcm"
	wantError(t, b.Validate(), domaincore.ErrUnsupportedEnvelope)
	b = e.Clone()
	b.Nonce[0] = 1
	b.Ciphertext[0] = 1
	b.AADHash[0] = 2
	if e.Nonce[0] != 0 || e.Ciphertext[0] != 0 || e.AADHash[0] != 1 {
		t.Fatal("envelope clone aliases buffers")
	}
	w := wrappedFixture()
	wantError(t, w.Validate(), nil)
	for _, change := range []func(*secretmodel.WrappedKeyMaterial){func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters = nil }, func(w *secretmodel.WrappedKeyMaterial) {
		w.KDFParameters = make([]byte, secretmodel.MaxKDFParameterBytes+1)
	}, func(w *secretmodel.WrappedKeyMaterial) { w.Salt = nil }, func(w *secretmodel.WrappedKeyMaterial) { w.Nonce = nil }, func(w *secretmodel.WrappedKeyMaterial) { w.Ciphertext = w.Ciphertext[:32] }, func(w *secretmodel.WrappedKeyMaterial) { w.ContextHash = [32]byte{} }, func(w *secretmodel.WrappedKeyMaterial) { w.ProtectorKeyID = "unexpected" }} {
		b := w.Clone()
		change(&b)
		wantError(t, b.Validate(), domaincore.ErrInvalidEnvelope)
	}
	other := w.Clone()
	other.ProtectorID = "kms"
	wantError(t, other.Validate(), domaincore.ErrUnsupportedEnvelope)
	i := secretmodel.InstanceKeyEnvelope{InstanceID: "instance-1", DataKeyVersion: 1, WrappedIDK: w}
	v := secretmodel.WalletKeyEnvelope{Ref: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, DataKeyVersion: 1, WrappedWDK: w}
	wantError(t, i.Validate(), nil)
	wantError(t, v.Validate(), nil)
	ic, vc := i.Clone(), v.Clone()
	ic.WrappedIDK.Salt[0] = 1
	ic.WrappedIDK.KDFParameters[0] = 'X'
	vc.WrappedWDK.Nonce[0] = 1
	vc.WrappedWDK.Ciphertext[0] = 1
	if w.Salt[0] != 0 || w.Nonce[0] != 0 || w.Ciphertext[0] != 0 || w.KDFParameters[0] == 'X' {
		t.Fatal("key envelope clone aliases buffers")
	}
	v.Ref.InstanceID = ""
	wantError(t, v.Validate(), domaincore.ErrInvalidEnvelope)
	i.DataKeyVersion = 0
	wantError(t, i.Validate(), domaincore.ErrInvalidEnvelope)
	if domaincore.ErrorCode(domaincore.ErrSecretAuthentication).Valid() {
		t.Fatal("secret errors changed persisted business error vocabulary")
	}
}
