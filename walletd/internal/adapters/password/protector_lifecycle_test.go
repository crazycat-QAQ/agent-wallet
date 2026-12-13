package password

import (
	"bytes"
	"context"
	"crypto/cipher"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"golang.org/x/crypto/chacha20poly1305"
	"reflect"
	"runtime"
	"testing"
	"time"
)

type unwindAEAD struct {
	cipher.AEAD
	seal func([]byte, []byte, []byte, []byte) []byte
	open func([]byte, []byte, []byte, []byte) ([]byte, error)
}

func (a unwindAEAD) Seal(d, n, p, b []byte) []byte { return a.seal(d, n, p, b) }

func (a unwindAEAD) Open(d, n, c, b []byte) ([]byte, error) { return a.open(d, n, c, b) }

func TestPasswordAbnormalExitClearsOwnedBuffersAndReleasesKDFGate(t *testing.T) {
	for _, stage := range []string{"wrap-constructor", "wrap-seal", "unwrap-constructor", "unwrap-open"} {
		for _, exit := range []string{"panic", "goexit"} {
			t.Run(stage+"/"+exit, func(t *testing.T) {
				key := owned(t, bytes.Repeat([]byte{0x73}, secretmodel.DataKeyBytes))
				pw := owned(t, []byte("PASSWORD-UNWIND-CANARY"))
				binding := binding(true)
				wrapped, err := fastEngine().wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: pw, Context: binding})
				want(t, err, nil)
				original := wrapped.Clone()
				var borrowedKey, borrowedPassword, kek, work []byte
				want(t, key.Use(func(raw []byte) error { borrowedKey = raw; return nil }), nil)
				want(t, pw.Use(func(raw []byte) error { borrowedPassword = raw; return nil }), nil)
				var randomBuffers [][]byte
				e := fastEngine()
				derive, entropy := e.derive, e.entropy
				e.derive = func(p, s []byte, params secretmodel.Argon2idParameters) ([]byte, error) {
					var err error
					kek, err = derive(p, s, params)
					return kek, err
				}
				e.entropy = entropyFn(func(b []byte) (int, error) {
					randomBuffers = append(randomBuffers, b)
					return entropy.Read(b)
				})
				abort := func() {
					if exit == "goexit" {
						runtime.Goexit()
					}
					panic("primitive-unwind")
				}
				e.newAEAD = func(k []byte) (cipher.AEAD, error) {
					if stage == "wrap-constructor" || stage == "unwrap-constructor" {
						abort()
					}
					real, err := chacha20poly1305.NewX(k)
					return unwindAEAD{AEAD: real,
						seal: func(_, _, _, _ []byte) []byte { abort(); return nil },
						open: func(d, _, _, _ []byte) ([]byte, error) {
							work = d[:cap(d)]
							copy(work, bytes.Repeat([]byte{0x5a}, len(work)))
							abort()
							return nil, nil
						},
					}, err
				}
				wrapping := stage == "wrap-constructor" || stage == "wrap-seal"
				returned := false
				var recovered any
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer func() { recovered = recover() }()
					if wrapping {
						_, _ = e.wrap(context.Background(), key, secretmodel.WrapKeyRequest{Password: pw, Context: binding})
					} else {
						_, _ = e.unwrap(context.Background(), wrapped, secretmodel.UnwrapKeyRequest{Password: pw, Context: binding})
					}
					returned = true
				}()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("protector fault did not unwind")
				}
				if returned || exit == "panic" && recovered != "primitive-unwind" || exit == "goexit" && recovered != nil {
					t.Fatal("primitive fault returned normally or changed panic")
				}
				if len(kek) != secretmodel.DataKeyBytes || pw.Len() != 0 {
					t.Fatal("fault did not derive KEK or revoke password borrow")
				}
				for _, b := range append(randomBuffers, kek, work, borrowedPassword) {
					if !bytes.Equal(b, make([]byte, len(b))) {
						t.Fatal("protector-owned buffer survived abnormal exit")
					}
				}
				if stage == "unwrap-open" && len(work) != secretmodel.DataKeyBytes {
					t.Fatal("fault did not exercise decryption work buffer")
				}
				if wrapping {
					if len(randomBuffers) != 2 || key.Len() != 0 || !bytes.Equal(borrowedKey, make([]byte, len(borrowedKey))) {
						t.Fatal("abnormal wrap retained its borrowed input or skipped entropy")
					}
				} else if key.Len() != secretmodel.DataKeyBytes || !reflect.DeepEqual(wrapped, original) {
					t.Fatal("abnormal unwrap mutated caller-owned input")
				}
				// Fresh callers must work: a panic or Goexit cannot strand the
				// process-wide KDF slot and deny all later unlock attempts.
				_, err = fastEngine().wrap(context.Background(), owned(t, bytes.Repeat([]byte{0x41}, secretmodel.DataKeyBytes)), secretmodel.WrapKeyRequest{Password: owned(t, []byte("fresh-password")), Context: binding})
				want(t, err, nil)
			})
		}
	}
}
