package bip39mnemonic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	bip39 "github.com/cosmos/go-bip39"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCodecSanitizesDependenciesAndClearsPartialBytes(t *testing.T) {
	words := codecSecret(t, []byte(publicMnemonic12))
	pass := codecSecret(t, []byte("pass"))
	canary := errors.New("PRIVATE-INPUT-ERROR-CANARY")
	for _, size := range []int{0, 63, 64, 65} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			e := productionCodecEngine()
			retained := bytes.Repeat([]byte{0x51}, size)
			e.seed = func(string, string) ([]byte, error) { return retained, canary }
			material, err := e.importMaterial(context.Background(), words, &pass)
			if err != domaincore.ErrMnemonicCodec || err.Error() != "MNEMONIC_CODEC_FAILED" {
				t.Fatal("upstream error escaped")
			}
			assertZeroImport(t, material)
			assertCleared(t, retained)
		})
	}
	for _, size := range []int{0, 16, 17, 18} {
		e := productionCodecEngine()
		retained := bytes.Repeat([]byte{0x51}, size)
		e.decode = func(string) ([]byte, error) { return retained, canary }
		result, err := e.decodeMnemonic(context.Background(), words)
		assertCodecFailure(t, result, err, domaincore.ErrInvalidMnemonic)
		assertCleared(t, retained)
	}
	e := productionCodecEngine()
	var retained []byte
	e.encode = func(p []byte) (string, error) { retained = p; p[0] = 1; return "PRIVATE-INPUT-CANARY", canary }
	input := codecSecret(t, make([]byte, 16))
	result, err := e.encodeEntropy(context.Background(), input)
	assertCodecFailure(t, result, err, domaincore.ErrMnemonicCodec)
	assertCleared(t, retained)
	secretEqual(t, input, make([]byte, 16))
	secretEqual(t, words, []byte(publicMnemonic12))
	secretEqual(t, pass, []byte("pass"))
}

func TestCodecCancellationClearsOutputsWithoutConsumingInputs(t *testing.T) {
	for _, stage := range []string{"before", "decode", "encode", "seed"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			words := codecSecret(t, []byte(publicMnemonic12))
			pass := codecSecret(t, []byte("pass"))
			e := productionCodecEngine()
			var retained [][]byte
			decode, encode, derive := e.decode, e.encode, e.seed
			e.decode = func(s string) ([]byte, error) {
				raw, err := decode(s)
				retained = append(retained, raw)
				if stage == "decode" {
					cancel()
				}
				return raw, err
			}
			e.encode = func(p []byte) (string, error) {
				retained = append(retained, p)
				value, err := encode(p)
				if stage == "encode" {
					cancel()
				}
				return value, err
			}
			e.seed = func(w, p string) ([]byte, error) {
				raw, err := derive(w, p)
				retained = append(retained, raw)
				if stage == "seed" {
					cancel()
				}
				return raw, err
			}
			if stage == "before" {
				cancel()
			}
			material, err := e.importMaterial(ctx, words, &pass)
			if err != context.Canceled {
				t.Fatal("cancelled import succeeded or returned wrong error")
			}
			assertZeroImport(t, material)
			for _, raw := range retained {
				assertCleared(t, raw)
			}
			secretEqual(t, words, []byte(publicMnemonic12))
			secretEqual(t, pass, []byte("pass"))
		})
	}
	words := codecSecret(t, []byte(publicMnemonic12))
	result, err := (BIP39MnemonicCodec{}).DeriveSeed(nil, words, nil)
	assertCodecFailure(t, result, err, domaincore.ErrInvalidArgument)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	result, err = (BIP39MnemonicCodec{}).DecodeMnemonic(ctx, words)
	assertCodecFailure(t, result, err, context.DeadlineExceeded)
}

func TestCodecRejectsIncorrectSuccessfulLibraryConversions(t *testing.T) {
	words := codecSecret(t, []byte(publicMnemonic12))
	for _, corruption := range []string{"padding", "checksum", "other-entropy"} {
		t.Run(corruption, func(t *testing.T) {
			e := productionCodecEngine()
			decode := e.decode
			var retained []byte
			e.decode = func(value string) ([]byte, error) {
				if corruption == "other-entropy" {
					other, err := e.encode(bytes.Repeat([]byte{0x51}, 16))
					if err != nil {
						return nil, err
					}
					value = other
				}
				packed, err := decode(value)
				if err == nil {
					if corruption == "padding" {
						packed[0] |= 0x10
					}
					if corruption == "checksum" {
						packed[len(packed)-1] ^= 1
					}
				}
				retained = packed
				return packed, err
			}
			result, err := e.decodeMnemonic(context.Background(), words)
			assertCodecFailure(t, result, err, domaincore.ErrInvalidMnemonic)
			assertCleared(t, retained)
		})
	}
	e := productionCodecEngine()
	encode := e.encode
	var retained []byte
	e.encode = func(raw []byte) (string, error) { retained = raw; raw[0] ^= 1; return encode(raw) }
	input := codecSecret(t, make([]byte, 16))
	result, err := e.encodeEntropy(context.Background(), input)
	assertCodecFailure(t, result, err, domaincore.ErrMnemonicCodec)
	assertCleared(t, retained)
	secretEqual(t, input, make([]byte, 16))
}

func TestImportDiscardsLateProfileChange(t *testing.T) {
	original := bip39.BigTwo
	defer func() { bip39.BigTwo = original }()
	words := codecSecret(t, []byte(publicMnemonic12))
	pass := codecSecret(t, []byte("pass"))
	e := productionCodecEngine()
	derive := e.seed
	var retained []byte
	e.seed = func(w, p string) ([]byte, error) {
		raw, err := derive(w, p)
		retained = raw
		bip39.BigTwo = nil
		return raw, err
	}
	material, err := e.importMaterial(context.Background(), words, &pass)
	if err != domaincore.ErrMnemonicCodec {
		t.Fatal("late profile change released material")
	}
	assertZeroImport(t, material)
	assertCleared(t, retained)
	secretEqual(t, words, []byte(publicMnemonic12))
	secretEqual(t, pass, []byte("pass"))
}

func TestCodecPanicClearsOwnedAndBorrowedBuffers(t *testing.T) {
	input := codecSecret(t, bytes.Repeat([]byte{0x51}, 16))
	var borrowed, temporary []byte
	if err := input.Use(func(raw []byte) error { borrowed = raw; return nil }); err != nil {
		t.Fatal(err)
	}
	e := productionCodecEngine()
	e.encode = func(raw []byte) (string, error) { temporary = raw; panic("probe") }
	didPanic := false
	func() {
		defer func() { didPanic = recover() != nil }()
		_, _ = e.encodeEntropy(context.Background(), input)
	}()
	if !didPanic || input.Len() != 0 {
		t.Fatal("panic was swallowed or borrow was retained")
	}
	assertCleared(t, borrowed)
	assertCleared(t, temporary)
}

func TestCodecInputDestructionRevokesLateOutputs(t *testing.T) {
	for _, operation := range []string{"decode", "derive", "import"} {
		for _, target := range []string{"words", "pass"} {
			if operation == "decode" && target == "pass" {
				continue
			}
			t.Run(operation+"/"+target, func(t *testing.T) {
				words := codecSecret(t, []byte(publicMnemonic12))
				pass := codecSecret(t, []byte("pass"))
				e := productionCodecEngine()
				entered, release := make(chan struct{}), make(chan struct{})
				t.Cleanup(func() {
					select {
					case <-release:
					default:
						close(release)
					}
				})
				var retained []byte
				if operation == "decode" {
					decode := e.decode
					e.decode = func(s string) ([]byte, error) {
						raw, err := decode(s)
						retained = raw
						close(entered)
						<-release
						return raw, err
					}
				} else {
					derive := e.seed
					e.seed = func(w, p string) ([]byte, error) {
						raw, err := derive(w, p)
						retained = raw
						close(entered)
						<-release
						return raw, err
					}
				}
				type outcome struct {
					secret   secretmodel.SecretBytes
					material walletmodel.ImportedMnemonicMaterial
					err      error
				}
				done := make(chan outcome, 1)
				go func() {
					var out outcome
					switch operation {
					case "decode":
						out.secret, out.err = e.decodeMnemonic(context.Background(), words)
					case "derive":
						out.secret, out.err = e.deriveSeed(context.Background(), words, &pass)
					case "import":
						out.material, out.err = e.importMaterial(context.Background(), words, &pass)
					}
					done <- out
				}()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("operation did not reach barrier")
				}
				if target == "words" {
					words.Destroy()
				} else {
					pass.Destroy()
				}
				close(release)
				select {
				case out := <-done:
					if out.err != domaincore.ErrSecretDestroyed {
						t.Fatal("destroyed input released late result")
					}
					assertZeroImport(t, out.material)
					if out.secret.Len() != 0 {
						t.Fatal("destroyed input released secret")
					}
					assertCleared(t, retained)
				case <-time.After(3 * time.Second):
					t.Fatal("operation did not unwind")
				}
			})
		}
	}
}

func TestImportOwnsCanonicalOutputs(t *testing.T) {
	words := codecSecret(t, []byte(" "+publicMnemonic12+"\n"))
	pass := codecSecret(t, []byte(" café "))
	material, err := (Importer{}).Import(context.Background(), words, &pass)
	if err != nil {
		t.Fatal(err)
	}
	defer material.Destroy()
	words.Destroy()
	pass.Destroy()
	secretEqual(t, material.Mnemonic, []byte(publicMnemonic12))
	secretEqual(t, *material.Passphrase, []byte(" cafe\u0301 "))
	secretEqual(t, material.Seed, standardSeed(t, publicMnemonic12, " cafe\u0301 "))
	copy := material
	copy.Destroy()
	for _, secret := range []secretmodel.SecretBytes{material.Entropy, material.Mnemonic, material.Seed, *material.Passphrase} {
		if secret.Len() != 0 {
			t.Fatal("copy destruction did not revoke all imported secrets")
		}
	}
}

func TestImportGoexitClearsBorrowsAndTemporaryBytes(t *testing.T) {
	words := codecSecret(t, []byte(publicMnemonic12))
	pass := codecSecret(t, []byte("pass"))
	var rawWords, rawPass, packed []byte
	if err := words.Use(func(raw []byte) error { rawWords = raw; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := pass.Use(func(raw []byte) error { rawPass = raw; return nil }); err != nil {
		t.Fatal(err)
	}
	e := productionCodecEngine()
	decode := e.decode
	e.decode = func(s string) ([]byte, error) { var err error; packed, err = decode(s); return packed, err }
	e.seed = func(string, string) ([]byte, error) { runtime.Goexit(); return nil, nil }
	done := make(chan struct{})
	returned := false
	go func() {
		defer close(done)
		_, _ = e.importMaterial(context.Background(), words, &pass)
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Goexit did not unwind import")
	}
	if returned || len(packed) != 17 {
		t.Fatal("Goexit test did not reach the intended stage")
	}
	assertCleared(t, rawWords)
	assertCleared(t, rawPass)
	assertCleared(t, packed)
}

func FuzzMnemonicDecode(f *testing.F) {
	for _, value := range []string{publicMnemonic12, " " + publicMnemonic12 + "\n", "abandon", strings.Repeat("abandon ", 11) + "abandon", "\xff", "\u0300"} {
		f.Add([]byte(value))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 || len(raw) > walletmodel.MaxMnemonicInputBytes+64 {
			return
		}
		words := codecSecret(t, raw)
		result, err := (BIP39MnemonicCodec{}).DecodeMnemonic(context.Background(), words)
		defer result.Destroy()
		if err != nil {
			assertCodecFailure(t, result, err, domaincore.ErrInvalidMnemonic)
			return
		}
		canonical, err := canonicalMnemonic(raw)
		if err != nil {
			t.Fatal("accepted words lack canonical representation")
		}
		defer clear(canonical)
		encoded, err := (BIP39MnemonicCodec{}).EncodeEntropy(context.Background(), result)
		if err != nil {
			t.Fatal("accepted mnemonic entropy cannot be encoded")
		}
		defer encoded.Destroy()
		secretEqual(t, encoded, canonical)
	})
}

func FuzzMnemonicCodecRoundTrip(f *testing.F) {
	f.Add(make([]byte, 16))
	f.Add(bytes.Repeat([]byte{0xff}, 32))
	f.Add(make([]byte, 24))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 || len(raw) > 64 {
			return
		}
		input := codecSecret(t, raw)
		words, err := (BIP39MnemonicCodec{}).EncodeEntropy(context.Background(), input)
		defer words.Destroy()
		if len(raw) != 16 && len(raw) != 32 {
			assertCodecFailure(t, words, err, domaincore.ErrInvalidArgument)
			return
		}
		if err != nil {
			t.Fatal("valid entropy failed encoding")
		}
		material, err := (Importer{}).Import(context.Background(), words, nil)
		if err != nil {
			t.Fatal("canonical mnemonic failed import")
		}
		defer material.Destroy()
		secretEqual(t, material.Entropy, raw)
		if err := words.Use(func(canonical []byte) error {
			secretEqual(t, material.Seed, standardSeed(t, string(canonical), ""))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
