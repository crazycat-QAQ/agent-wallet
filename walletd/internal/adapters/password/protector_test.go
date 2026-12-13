package password

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func want(t testing.TB, got, expected error) {
	t.Helper()
	if !errors.Is(got, expected) {
		t.Fatalf("got %v want %v", got, expected)
	}
}

func owned(t testing.TB, b []byte) secretmodel.SecretBytes {
	t.Helper()
	s, e := secretmodel.NewSecretBytes(b)
	want(t, e, nil)
	t.Cleanup(s.Destroy)
	return s
}

func binding(wallet bool) secretmodel.KeyWrapContext {
	c := secretmodel.KeyWrapContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, ProtectorID: "password"}
	if wallet {
		c.Scope.Kind = secretmodel.ScopeWallet
		c.Scope.WalletID = "wallet-1"
	}
	return c
}

func checkPlain(t testing.TB, s secretmodel.SecretBytes, b []byte) {
	t.Helper()
	want(t, s.Use(func(raw []byte) error {
		if !bytes.Equal(raw, b) {
			t.Fatal("unwrapped key differs")
		}
		return nil
	}), nil)
}

type entropyFn func([]byte) (int, error)

func (f entropyFn) Read(b []byte) (int, error) { return f(b) }

// Fast seams are private test code; production always invokes Argon2id.
func fastEngine() engine {
	return engine{entropyFn(func(b []byte) (int, error) {
		for i := range b {
			b[i] = byte(i + 1)
		}
		return len(b), nil
	}), func(p, s []byte, a secretmodel.Argon2idParameters) ([]byte, error) {
		param, _ := a.MarshalBinary()
		h := sha256.New()
		_, _ = h.Write(p)
		_, _ = h.Write(s)
		_, _ = h.Write(param)
		return h.Sum(nil), nil
	}, chacha20poly1305.NewX, secretmodel.DefaultArgon2idParameters()}
}

func TestPasswordProtectorRealRoundTripAndRewrapMaterial(t *testing.T) {
	p := PasswordProtector{}
	want(t, p.Health(context.Background()), nil)
	keyBytes := bytes.Repeat([]byte{0x93}, 32)
	key := owned(t, keyBytes)
	password := owned(t, []byte(" long public test password 密码 "))
	for _, wallet := range []bool{false, true} {
		ctx := binding(wallet)
		one, err := p.WrapKey(context.Background(), key, secretmodel.WrapKeyRequest{Password: password, Context: ctx})
		want(t, err, nil)
		want(t, one.Validate(), nil)
		two, err := p.WrapKey(context.Background(), key, secretmodel.WrapKeyRequest{Password: password, Context: ctx})
		want(t, err, nil)
		if bytes.Equal(one.Salt, two.Salt) || bytes.Equal(one.Nonce, two.Nonce) || bytes.Equal(one.Ciphertext, two.Ciphertext) {
			t.Fatal("new wrapper reused salt/nonce/ciphertext")
		}
		out, err := p.UnwrapKey(context.Background(), one, secretmodel.UnwrapKeyRequest{Password: password, Context: ctx})
		want(t, err, nil)
		checkPlain(t, out, keyBytes)
		out.Destroy()
		wrong := owned(t, []byte("wrong public test password"))
		out, err = p.UnwrapKey(context.Background(), one, secretmodel.UnwrapKeyRequest{Password: wrong, Context: ctx})
		want(t, err, domaincore.ErrSecretAuthentication)
		if out.Len() != 0 {
			t.Fatal("wrong password released data key")
		}
		if wallet {
			next := owned(t, []byte("another public password"))
			updated, err := p.WrapKey(context.Background(), key, secretmodel.WrapKeyRequest{Password: next, Context: ctx})
			want(t, err, nil)
			out, err = p.UnwrapKey(context.Background(), updated, secretmodel.UnwrapKeyRequest{Password: next, Context: ctx})
			want(t, err, nil)
			checkPlain(t, out, keyBytes)
			out.Destroy()
			_, err = p.UnwrapKey(context.Background(), updated, secretmodel.UnwrapKeyRequest{Password: password, Context: ctx})
			want(t, err, domaincore.ErrSecretAuthentication)
			if updated.ContextHash != one.ContextHash {
				t.Fatal("password change changed data-key context")
			}
		}
	}
	if key.Len() != 32 || password.Len() == 0 {
		t.Fatal("protector consumed caller inputs")
	}
}

func TestMalformedParametersNeverReachKDF(t *testing.T) {
	e := fastEngine()
	key := owned(t, make([]byte, 32))
	pw := owned(t, []byte("password"))
	ctx := binding(true)
	valid, err := e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: pw, Context: ctx})
	want(t, err, nil)
	for name, mutate := range map[string]func(*secretmodel.WrappedKeyMaterial){
		"low-memory": func(w *secretmodel.WrappedKeyMaterial) {
			binary.BigEndian.PutUint32(w.KDFParameters[2:6], secretmodel.MinArgonMemoryKiB-1)
		},
		"huge-memory": func(w *secretmodel.WrappedKeyMaterial) { binary.BigEndian.PutUint32(w.KDFParameters[2:6], ^uint32(0)) },
		"low-time":    func(w *secretmodel.WrappedKeyMaterial) { binary.BigEndian.PutUint32(w.KDFParameters[6:10], 1) },
		"huge-time":   func(w *secretmodel.WrappedKeyMaterial) { binary.BigEndian.PutUint32(w.KDFParameters[6:10], ^uint32(0)) },
		"zero-lanes":  func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters[10] = 0 },
		"huge-lanes":  func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters[10] = 255 },
		"key-size":    func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters[11] = 255 },
		"trailing":    func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters = append(w.KDFParameters, 0) },
		"salt":        func(w *secretmodel.WrappedKeyMaterial) { w.Salt = w.Salt[:15] },
		"nonce":       func(w *secretmodel.WrappedKeyMaterial) { w.Nonce = nil },
		"ciphertext":  func(w *secretmodel.WrappedKeyMaterial) { w.Ciphertext = w.Ciphertext[:47] },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid.Clone()
			mutate(&bad)
			e := e
			called := false
			e.derive = func([]byte, []byte, secretmodel.Argon2idParameters) ([]byte, error) { called = true; return nil, nil }
			out, err := e.unwrap(context.Background(), bad, secretmodel.UnwrapKeyRequest{Password: pw, Context: ctx})
			want(t, err, domaincore.ErrInvalidEnvelope)
			if called || out.Len() != 0 {
				t.Fatal("unsafe KDF parameters executed")
			}
		})
	}
	for _, mutate := range []func(*secretmodel.WrappedKeyMaterial){func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters[0] = 2 }, func(w *secretmodel.WrappedKeyMaterial) { w.KDFParameters[1] = 0x10 }, func(w *secretmodel.WrappedKeyMaterial) { w.KDF = "argon2i" }, func(w *secretmodel.WrappedKeyMaterial) { w.ProtectorID = "kms" }, func(w *secretmodel.WrappedKeyMaterial) { w.WrapAlgorithm = "aes" }} {
		bad := valid.Clone()
		mutate(&bad)
		_, err := e.unwrap(context.Background(), bad, secretmodel.UnwrapKeyRequest{Password: pw, Context: ctx})
		want(t, err, domaincore.ErrUnsupportedEnvelope)
	}
}

func TestWrapperAuthenticationBindsContextAndHeader(t *testing.T) {
	e := fastEngine()
	// Deliberately constant KEK: authentication must still bind the full header
	// and scope, rather than relying solely on changes in the KDF output.
	e.derive = func([]byte, []byte, secretmodel.Argon2idParameters) ([]byte, error) { return make([]byte, 32), nil }
	key := owned(t, bytes.Repeat([]byte{7}, 32))
	pw := owned(t, []byte("password"))
	for _, wallet := range []bool{false, true} {
		ctx := binding(wallet)
		w, err := e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: pw, Context: ctx})
		want(t, err, nil)
		for name, change := range map[string]func(*secretmodel.KeyWrapContext){"environment": func(c *secretmodel.KeyWrapContext) { c.Environment = "prod" }, "instance": func(c *secretmodel.KeyWrapContext) { c.Scope.InstanceID = "instance-2" }, "role": func(c *secretmodel.KeyWrapContext) { c.NodeRole = domaincore.RolePolicy }, "key-version": func(c *secretmodel.KeyWrapContext) { c.DataKeyVersion++ }} {
			t.Run(fmt.Sprintf("%t/%s", wallet, name), func(t *testing.T) {
				c := ctx
				change(&c)
				bad := w.Clone()
				_, bad.ContextHash, err = prepare(context.Background(), c)
				want(t, err, nil)
				out, err := e.unwrap(context.Background(), bad, secretmodel.UnwrapKeyRequest{Password: pw, Context: c})
				want(t, err, domaincore.ErrSecretAuthentication)
				if out.Len() != 0 {
					t.Fatal("forged ContextHash bypassed AEAD")
				}
			})
		}
		for _, change := range []func(*secretmodel.WrappedKeyMaterial){func(w *secretmodel.WrappedKeyMaterial) { w.Salt[0] ^= 1 }, func(w *secretmodel.WrappedKeyMaterial) { w.Nonce[0] ^= 1 }, func(w *secretmodel.WrappedKeyMaterial) { w.Ciphertext[0] ^= 1 }, func(w *secretmodel.WrappedKeyMaterial) { w.Ciphertext[47] ^= 1 }, func(w *secretmodel.WrappedKeyMaterial) { binary.BigEndian.PutUint32(w.KDFParameters[6:10], 4) }} {
			bad := w.Clone()
			change(&bad)
			out, err := e.unwrap(context.Background(), bad, secretmodel.UnwrapKeyRequest{Password: pw, Context: ctx})
			want(t, err, domaincore.ErrSecretAuthentication)
			if out.Len() != 0 {
				t.Fatal("tampered wrapper returned key")
			}
		}
		c := binding(!wallet)
		if wallet {
			c = ctx
			c.Scope.WalletID = "wallet-2"
		}
		bad := w.Clone()
		_, bad.ContextHash, err = prepare(context.Background(), c)
		want(t, err, nil)
		_, err = e.unwrap(context.Background(), bad, secretmodel.UnwrapKeyRequest{Password: pw, Context: c})
		want(t, err, domaincore.ErrSecretAuthentication)
	}
}

func TestContextInputAndEntropyFailures(t *testing.T) {
	e := fastEngine()
	key := owned(t, make([]byte, 32))
	pw := owned(t, []byte("CANARY-PASSWORD"))
	r := secretmodel.WrapKeyRequest{Password: pw, Context: binding(true)}
	_, err := e.wrap(nil, key, r)
	want(t, err, domaincore.ErrInvalidArgument)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = e.wrap(ctx, key, r)
	want(t, err, context.Canceled)
	_, err = e.wrap(context.Background(), owned(t, make([]byte, 31)), r)
	want(t, err, domaincore.ErrInvalidArgument)
	_, err = e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: owned(t, make([]byte, secretmodel.MaxPasswordBytes+1)), Context: r.Context})
	want(t, err, domaincore.ErrInvalidArgument)
	_, err = e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: secretmodel.SecretBytes{}, Context: r.Context})
	want(t, err, domaincore.ErrSecretDestroyed)
	r.Context.ProtectorID = "kms"
	_, err = e.wrap(context.Background(), key, r)
	want(t, err, domaincore.ErrUnsupportedEnvelope)
	r.Context.ProtectorID = "password"
	for _, failCall := range []int{1, 2} {
		calls := 0
		var buffers [][]byte
		e.entropy = entropyFn(func(b []byte) (int, error) {
			calls++
			buffers = append(buffers, b)
			copy(b, "CANARY")
			if calls == failCall {
				return len(b) - 1, errors.New("CANARY-ENTROPY")
			}
			return len(b), nil
		})
		w, err := e.wrap(context.Background(), key, r)
		want(t, err, domaincore.ErrEntropyFailure)
		if !reflect.DeepEqual(w, secretmodel.WrappedKeyMaterial{}) || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("entropy failure returned data")
		}
		for _, b := range buffers {
			if !bytes.Equal(b, make([]byte, len(b))) {
				t.Fatal("partial wrapper retained random data")
			}
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("request", "value", r)
	if strings.Contains(logs.String(), "CANARY") {
		t.Fatal("request logging leaked password")
	}
}

type interceptAEAD struct {
	cipher.AEAD
	open func([]byte, []byte, []byte, []byte) ([]byte, error)
}

func (a interceptAEAD) Open(d, n, c, b []byte) ([]byte, error) { return a.open(d, n, c, b) }

func TestTemporaryMaterialCleanupAndCanceledBorrow(t *testing.T) {
	e := fastEngine()
	key := owned(t, make([]byte, 32))
	pw := owned(t, []byte("password"))
	c := binding(true)
	w, err := e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: pw, Context: c})
	want(t, err, nil)
	for _, mode := range []string{"derive-error", "short-kek", "auth-error", "cancel-after-open", "destroy-password"} {
		t.Run(mode, func(t *testing.T) {
			e := fastEngine()
			pw := owned(t, []byte("password"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var kek, work, plain []byte
			original := e.derive
			e.derive = func(p, s []byte, a secretmodel.Argon2idParameters) ([]byte, error) {
				var err error
				kek, err = original(p, s, a)
				if mode == "derive-error" {
					err = errors.New("CANARY-KDF")
				}
				if mode == "short-kek" {
					clear(kek)
					kek = kek[:31]
				}
				return kek, err
			}
			e.newAEAD = func(k []byte) (cipher.AEAD, error) {
				real, err := chacha20poly1305.NewX(k)
				return interceptAEAD{real, func(d, n, c, b []byte) ([]byte, error) {
					work = d[:cap(d)]
					if mode == "auth-error" {
						copy(work, "CANARY")
						plain = []byte("CANARY-PLAINTEXT")
						return plain, errors.New("CANARY-AUTH")
					}
					plain, err = real.Open(d, n, c, b)
					if mode == "cancel-after-open" {
						cancel()
					}
					if mode == "destroy-password" {
						pw.Destroy()
					}
					return plain, err
				}}, err
			}
			out, err := e.unwrap(ctx, w, secretmodel.UnwrapKeyRequest{Password: pw, Context: c})
			expected := error(domaincore.ErrKeyDerivation)
			if mode == "auth-error" {
				expected = domaincore.ErrSecretAuthentication
			}
			if mode == "cancel-after-open" {
				expected = context.Canceled
			}
			if mode == "destroy-password" {
				expected = domaincore.ErrSecretDestroyed
			}
			want(t, err, expected)
			if out.Len() != 0 || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("failed unwrap leaked material")
			}
			for _, b := range [][]byte{kek, work, plain} {
				if !bytes.Equal(b, make([]byte, len(b))) {
					t.Fatal("temporary material survived")
				}
			}
		})
	}
}

func TestKDFGateIsProcessWideAndWaitsForCanceledWork(t *testing.T) {
	e := fastEngine()
	key := owned(t, make([]byte, 32))
	pw := owned(t, []byte("password"))
	r := secretmodel.WrapKeyRequest{Password: pw, Context: binding(true)}
	started, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.derive = func([]byte, []byte, secretmodel.Argon2idParameters) ([]byte, error) {
		close(started)
		<-release
		return make([]byte, 32), nil
	}
	done := make(chan error, 1)
	go func() { _, err := e.wrap(ctx, key, r); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("KDF not started")
	}
	cancel()
	// A distinct public Protector instance cannot bypass the process limit.
	_, err := (PasswordProtector{}).WrapKey(context.Background(), owned(t, make([]byte, 32)), secretmodel.WrapKeyRequest{Password: owned(t, []byte("other")), Context: r.Context})
	want(t, err, domaincore.ErrProtectorBusy)
	release <- struct{}{}
	want(t, <-done, context.Canceled)
	_, err = fastEngine().wrap(context.Background(), key, r)
	want(t, err, nil)
}

func TestPublishedArgon2idPrimitiveVector(t *testing.T) {
	// Go v0.57.0 argon2_test.go TestVectors, generated with the PHC reference
	// CLI. Weak parameters are used ONLY against the private primitive here;
	// the production envelope decoder rejects them before invoking Argon2id.
	p := secretmodel.Argon2idParameters{Version: 0x13, MemoryKiB: 64, Iterations: 1, Parallelism: 1, KeyBytes: 24}
	k, err := productionEngine().derive([]byte("password"), []byte("somesalt"), p)
	want(t, err, nil)
	defer clear(k)
	if hex.EncodeToString(k) != "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb" {
		t.Fatal("published Argon2id vector differs")
	}
	if argon2.Version != int(secretmodel.Argon2Version) {
		t.Fatal("Argon version drift")
	}
}
