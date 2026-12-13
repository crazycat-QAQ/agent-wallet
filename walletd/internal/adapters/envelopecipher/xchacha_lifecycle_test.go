package envelopecipher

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

func TestEnvelopeAbnormalExitClearsPurposeKeyAndWork(t *testing.T) {
	for _, stage := range []string{"encrypt-constructor", "encrypt-seal", "decrypt-constructor", "decrypt-open"} {
		for _, exit := range []string{"panic", "goexit"} {
			t.Run(stage+"/"+exit, func(t *testing.T) {
				aad := aadFor(true)
				handle := newHandle(t, aad)
				plain := secret(t, []byte("ENVELOPE-UNWIND-CANARY"))
				envelope, err := fixedEngine().encrypt(context.Background(), plain, aad, handle)
				wantError(t, err, nil)
				original := envelope.Clone()
				var borrowedPlain, purposeKey, work, nonce []byte
				wantError(t, plain.Use(func(raw []byte) error { borrowedPlain = raw; return nil }), nil)
				abort := func() {
					if exit == "goexit" {
						runtime.Goexit()
					}
					panic("primitive-unwind")
				}
				engine := fixedEngine()
				entropy := engine.entropy
				engine.entropy = entropyFunc(func(b []byte) (int, error) {
					nonce = b
					return entropy.Read(b)
				})
				engine.newAEAD = func(k []byte) (cipher.AEAD, error) {
					purposeKey = k
					if stage == "encrypt-constructor" || stage == "decrypt-constructor" {
						abort()
					}
					real, err := chacha20poly1305.NewX(k)
					return interceptAEAD{AEAD: real,
						seal: func(_, _, _, _ []byte) []byte { abort(); return nil },
						open: func(d, _, _, _ []byte) ([]byte, error) {
							work = d[:cap(d)]
							copy(work, bytes.Repeat([]byte{0x6b}, len(work)))
							abort()
							return nil, nil
						},
					}, err
				}
				encrypting := stage == "encrypt-constructor" || stage == "encrypt-seal"
				returned := false
				var recovered any
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer func() { recovered = recover() }()
					if encrypting {
						_, _ = engine.encrypt(context.Background(), plain, aad, handle)
					} else {
						_, _ = engine.decrypt(context.Background(), envelope, aad, handle)
					}
					returned = true
				}()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("envelope cipher fault did not unwind")
				}
				if returned || exit == "panic" && recovered != "primitive-unwind" || exit == "goexit" && recovered != nil {
					t.Fatal("primitive fault returned normally or changed panic")
				}
				if len(purposeKey) != secretmodel.DataKeyBytes || handle.last.Len() != 0 {
					t.Fatal("fault did not acquire and revoke its purpose key")
				}
				for _, b := range [][]byte{purposeKey, work, nonce} {
					if !bytes.Equal(b, make([]byte, len(b))) {
						t.Fatal("envelope-owned buffer survived abnormal exit")
					}
				}
				if stage == "decrypt-open" && len(work) != len(borrowedPlain) || stage == "encrypt-seal" && len(nonce) != secretmodel.EnvelopeNonceBytes {
					t.Fatal("fault did not reach its work buffer")
				}
				if encrypting {
					if plain.Len() != 0 || !bytes.Equal(borrowedPlain, make([]byte, len(borrowedPlain))) {
						t.Fatal("abnormal encrypt retained its borrowed plaintext")
					}
				} else if plain.Len() != len(borrowedPlain) {
					t.Fatal("abnormal decrypt consumed unrelated caller plaintext")
				}
				if handle.SecretBytes.Len() != secretmodel.DataKeyBytes || !reflect.DeepEqual(envelope, original) {
					t.Fatal("abnormal exit consumed the source handle or changed input envelope")
				}
				// The per-call purpose key is gone, while a still-authorized
				// source handle remains capable of a fresh independent call.
				out, err := fixedEngine().decrypt(context.Background(), envelope, aad, handle)
				wantError(t, err, nil)
				assertPlain(t, out, []byte("ENVELOPE-UNWIND-CANARY"))
				out.Destroy()
			})
		}
	}
}
