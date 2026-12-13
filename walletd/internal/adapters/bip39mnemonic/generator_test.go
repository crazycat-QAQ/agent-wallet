package bip39mnemonic

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha512"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
	"strings"
	"sync"
	"testing"
)

// Test-only entropy injection stays behind the package-private engine. The
// public Generator and bootstrap factory have no entropy/reader parameters.
func fixedGeneration(data []byte) generationEngine {
	e := productionGenerationEngine()
	e.read = func(p []byte) (int, error) {
		copy(p, data)
		return len(data), nil
	}
	return e
}

func assertZeroGeneration(t testing.TB, material walletmodel.GeneratedMnemonicMaterial) {
	t.Helper()
	if material.Encoding != (walletmodel.MnemonicFormat{}) || material.Entropy.Len() != 0 || material.Mnemonic.Len() != 0 || material.Seed.Len() != 0 {
		t.Fatal("generation failure released partial material")
	}
}

func assertCleared(t testing.TB, raw []byte) {
	t.Helper()
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("owned temporary bytes were not cleared")
	}
}

func assertGeneratedSeed(t testing.TB, material walletmodel.GeneratedMnemonicMaterial) {
	t.Helper()
	if material.Encoding.Validate() != nil || material.Entropy.Len() != 32 || material.Seed.Len() != 64 {
		t.Fatal("generated material profile differs")
	}
	err := material.Mnemonic.Use(func(words []byte) error {
		if len(strings.Split(string(words), " ")) != 24 {
			t.Fatal("new wallet did not receive 24 words")
		}
		// Independent implementation: the Go standard library, rather than the
		// upstream module's x/crypto/pbkdf2, verifies the empty passphrase path.
		seed, err := pbkdf2.Key(sha512.New, string(words), []byte("mnemonic"), 2048, 64)
		if err != nil {
			return err
		}
		defer clear(seed)
		return material.Seed.Use(func(actual []byte) error {
			if !bytes.Equal(actual, seed) {
				t.Fatal("generated seed differs from independent empty-passphrase answer")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal("generated secret was unavailable")
	}
}

func TestGenerateOfficial256BitInputs(t *testing.T) {
	count := 0
	for i, vector := range hdvectors.BIP39(t)["english"] {
		entropy := decodePublicHex(t, vector.EntropyHex)
		if len(entropy) != 32 {
			continue
		}
		count++
		t.Run(fmt.Sprintf("english-%02d", i), func(t *testing.T) {
			material, err := fixedGeneration(entropy).generate(context.Background())
			if err != nil {
				t.Fatal("official entropy failed generation")
			}
			defer material.Destroy()
			if err := material.Entropy.Use(func(actual []byte) error {
				if !bytes.Equal(actual, entropy) {
					t.Fatal("original entropy or leading zeros changed")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := material.Mnemonic.Use(func(actual []byte) error {
				if string(actual) != vector.Mnemonic {
					t.Fatal("generated words differ from the official answer")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// The official Seed uses TREZOR, while new wallets deliberately use
			// empty. Compare the actual generation path to an independent KDF.
			assertGeneratedSeed(t, material)
		})
	}
	if count != 8 {
		t.Fatal("missing official 256-bit entropy vectors")
	}
}

func TestGenerateChecksCountAndClearsReturnedFailures(t *testing.T) {
	canary := errors.New("PRIVATE-INPUT-CANARY")
	for _, tc := range []struct {
		name string
		n    int
		err  error
	}{
		{"short", 31, nil}, {"empty", 0, nil}, {"oversized-count", 33, nil},
		{"negative-count", -1, nil}, {"partial-error", 7, canary}, {"full-error", 32, canary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := productionGenerationEngine()
			var retained []byte
			e.read = func(p []byte) (int, error) {
				retained = p
				for i := range p {
					p[i] = 0x51
				}
				return tc.n, tc.err
			}
			e.encode = func([]byte) (string, error) { t.Fatal("bad entropy reached encoder"); return "", nil }
			material, err := e.generate(context.Background())
			if err != domaincore.ErrEntropyFailure || err.Error() != "ENTROPY_FAILURE" {
				t.Fatal("entropy error was not sanitized")
			}
			assertZeroGeneration(t, material)
			assertCleared(t, retained)
		})
	}
}

func TestGenerateRejectsBrokenOutputs(t *testing.T) {
	canary := errors.New("PRIVATE-MNEMONIC-CANARY")
	for _, tc := range []struct {
		name string
		edit func(*generationEngine, *[]byte)
	}{
		{"encode-error", func(e *generationEngine, _ *[]byte) {
			e.encode = func([]byte) (string, error) { return "PRIVATE-MNEMONIC-CANARY", canary }
		}},
		{"wrong-word-count", func(e *generationEngine, _ *[]byte) {
			e.encode = func([]byte) (string, error) { return publicMnemonic12, nil }
		}},
		{"invalid-separator", func(e *generationEngine, _ *[]byte) {
			base := e.encode
			e.encode = func(p []byte) (string, error) { words, err := base(p); return words + " ", err }
		}},
		{"unknown-word", func(e *generationEngine, _ *[]byte) {
			e.encode = func([]byte) (string, error) { return strings.Repeat("canary ", 23) + "canary", nil }
		}},
		{"input-mutation", func(e *generationEngine, _ *[]byte) {
			base := e.encode
			e.encode = func(p []byte) (string, error) { p[0] = 1; return base(p) }
		}},
		{"packed-error", func(e *generationEngine, retained *[]byte) {
			e.decode = func(string) ([]byte, error) { *retained = bytes.Repeat([]byte{0x51}, 33); return *retained, canary }
		}},
		{"packed-length", func(e *generationEngine, retained *[]byte) {
			e.decode = func(string) ([]byte, error) { *retained = bytes.Repeat([]byte{0x51}, 32); return *retained, nil }
		}},
		{"packed-checksum", func(e *generationEngine, retained *[]byte) {
			base := e.decode
			e.decode = func(s string) ([]byte, error) { raw, err := base(s); raw[32] ^= 1; *retained = raw; return raw, err }
		}},
		{"seed-error", func(e *generationEngine, retained *[]byte) {
			e.seed = func(string, string) ([]byte, error) {
				*retained = bytes.Repeat([]byte{0x51}, 64)
				return *retained, canary
			}
		}},
		{"seed-short", func(e *generationEngine, retained *[]byte) {
			e.seed = func(string, string) ([]byte, error) {
				*retained = bytes.Repeat([]byte{0x51}, 63)
				return *retained, nil
			}
		}},
		{"seed-long", func(e *generationEngine, retained *[]byte) {
			e.seed = func(string, string) ([]byte, error) {
				*retained = bytes.Repeat([]byte{0x51}, 65)
				return *retained, nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixedGeneration(make([]byte, 32))
			var temporary []byte
			tc.edit(&e, &temporary)
			material, err := e.generate(context.Background())
			if err != domaincore.ErrMnemonicGeneration || err.Error() != "MNEMONIC_GENERATION_FAILED" || !domaincore.ErrMnemonicGeneration.Valid() {
				t.Fatal("broken crypto output escaped a stable generation failure")
			}
			assertZeroGeneration(t, material)
			assertCleared(t, temporary)
		})
	}
}

func TestGenerateCancellationAtEveryStage(t *testing.T) {
	for _, stage := range []string{"before", "read", "encode", "decode", "seed"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := fixedGeneration(make([]byte, 32))
			var retained [][]byte
			read := e.read
			e.read = func(p []byte) (int, error) {
				retained = append(retained, p)
				n, err := read(p)
				if stage == "read" {
					cancel()
				}
				return n, err
			}
			encode := e.encode
			e.encode = func(p []byte) (string, error) {
				words, err := encode(p)
				if stage == "encode" {
					cancel()
				}
				return words, err
			}
			decode := e.decode
			e.decode = func(s string) ([]byte, error) {
				raw, err := decode(s)
				retained = append(retained, raw)
				if stage == "decode" {
					cancel()
				}
				return raw, err
			}
			seed := e.seed
			e.seed = func(s, passphrase string) ([]byte, error) {
				raw, err := seed(s, passphrase)
				retained = append(retained, raw)
				if stage == "seed" {
					cancel()
				}
				return raw, err
			}
			if stage == "before" {
				cancel()
			}
			material, err := e.generate(ctx)
			if err != context.Canceled {
				t.Fatal("cancelled generation returned a result or wrong error")
			}
			assertZeroGeneration(t, material)
			for _, raw := range retained {
				assertCleared(t, raw)
			}
		})
	}
	material, err := (Generator{}).Generate(nil)
	if err != domaincore.ErrInvalidArgument {
		t.Fatal("nil context accepted")
	}
	assertZeroGeneration(t, material)
}

func TestGenerateOwnsResultsAndClearsTemporaryBuffers(t *testing.T) {
	e := fixedGeneration(make([]byte, 32))
	var entropy, packed, seed []byte
	read, decode, derive := e.read, e.decode, e.seed
	e.read = func(p []byte) (int, error) { entropy = p; return read(p) }
	e.decode = func(s string) ([]byte, error) { var err error; packed, err = decode(s); return packed, err }
	e.seed = func(s, p string) ([]byte, error) { var err error; seed, err = derive(s, p); return seed, err }
	material, err := e.generate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer material.Destroy()
	for _, raw := range [][]byte{entropy, packed, seed} {
		assertCleared(t, raw)
	}
	assertGeneratedSeed(t, material)
	material.Mnemonic.Destroy()
	if material.Entropy.Len() != 32 || material.Seed.Len() != 64 {
		t.Fatal("independent output secrets alias each other")
	}
}

func TestProductionGeneratorConcurrentCalls(t *testing.T) {
	type outcome struct {
		material walletmodel.GeneratedMnemonicMaterial
		err      error
	}
	results := make(chan outcome, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			material, err := (Generator{}).Generate(context.Background())
			results <- outcome{material, err}
		})
	}
	workers.Wait()
	close(results)
	for result := range results {
		t.Cleanup(result.material.Destroy)
		if result.err != nil {
			t.Fatal("fixed production generator failed")
		}
		assertGeneratedSeed(t, result.material)
	}
}

func FuzzGeneratedMnemonicMaterial(f *testing.F) {
	for _, size := range []int{0, 31, 32, 33} {
		f.Add(bytes.Repeat([]byte{0x51}, size))
	}
	f.Add(make([]byte, 32))
	f.Add(bytes.Repeat([]byte{0xff}, 32))
	f.Fuzz(func(t *testing.T, raw []byte) {
		material, err := fixedGeneration(raw).generate(context.Background())
		defer material.Destroy()
		if len(raw) != 32 {
			if err != domaincore.ErrEntropyFailure {
				t.Fatal("wrong entropy length accepted")
			}
			assertZeroGeneration(t, material)
			return
		}
		if err != nil {
			t.Fatal("valid entropy rejected")
		}
		assertGeneratedSeed(t, material)
	})
}
