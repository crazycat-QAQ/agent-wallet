package bip39mnemonic

import (
	"bytes"
	"context"
	bip39 "github.com/cosmos/go-bip39"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"math/big"
	"runtime"
	"testing"
	"time"
)

func TestGenerateRejectsModifiedLibraryProfile(t *testing.T) {
	for _, mutate := range []struct {
		name  string
		apply func() func()
	}{
		{"wordlist", func() func() {
			original := bip39.WordList
			bip39.WordList = append([]string(nil), original...)
			bip39.WordList[0] = "canary"
			return func() { bip39.WordList = original }
		}},
		{"english-wordlist", func() func() {
			original := bip39.EnglishWordList
			bip39.EnglishWordList = append([]string(nil), original...)
			bip39.EnglishWordList[0] = "canary"
			return func() { bip39.EnglishWordList = original }
		}},
		{"reverse-map", func() func() {
			original := bip39.ReverseWordMap["abandon"]
			bip39.ReverseWordMap["abandon"] = 1
			return func() { bip39.ReverseWordMap["abandon"] = original }
		}},
		{"nil-integer", func() func() {
			original := bip39.BigOne
			bip39.BigOne = nil
			return func() { bip39.BigOne = original }
		}},
		{"changed-integer", func() func() {
			original := bip39.BigTwo
			bip39.BigTwo = big.NewInt(3)
			return func() { bip39.BigTwo = original }
		}},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			restore := mutate.apply()
			defer restore()
			e := productionGenerationEngine()
			e.read = func([]byte) (int, error) {
				t.Fatal("changed library configuration reached entropy generation")
				return 0, nil
			}
			material, err := e.generate(context.Background())
			if err != domaincore.ErrMnemonicGeneration {
				t.Fatal("modified upstream globals were accepted")
			}
			assertZeroGeneration(t, material)
		})
	}
	if !validUpstreamProfile() {
		t.Fatal("test did not restore the library profile")
	}
}

func TestGenerateDiscardsLateProfileChange(t *testing.T) {
	original := bip39.BigTwo
	defer func() { bip39.BigTwo = original }()
	e := fixedGeneration(make([]byte, 32))
	derive := e.seed
	var retained []byte
	e.seed = func(words, passphrase string) ([]byte, error) {
		raw, err := derive(words, passphrase)
		retained = raw
		bip39.BigTwo = big.NewInt(3)
		return raw, err
	}
	material, err := e.generate(context.Background())
	if err != domaincore.ErrMnemonicGeneration {
		t.Fatal("late profile change released generated secrets")
	}
	assertZeroGeneration(t, material)
	assertCleared(t, retained)
}

func TestGeneratePanicClearsOwnedBuffers(t *testing.T) {
	for _, stage := range []string{"read", "encode", "decode", "seed"} {
		t.Run(stage, func(t *testing.T) {
			e := fixedGeneration(bytes.Repeat([]byte{0x51}, 32))
			var retained [][]byte
			read := e.read
			e.read = func(p []byte) (int, error) {
				retained = append(retained, p)
				n, err := read(p)
				if stage == "read" {
					panic("probe")
				}
				return n, err
			}
			if stage == "encode" {
				e.encode = func([]byte) (string, error) { panic("probe") }
			}
			decode := e.decode
			e.decode = func(words string) ([]byte, error) {
				if stage == "decode" {
					panic("probe")
				}
				raw, err := decode(words)
				retained = append(retained, raw)
				return raw, err
			}
			if stage == "seed" {
				e.seed = func(string, string) ([]byte, error) { panic("probe") }
			}
			didPanic := false
			func() {
				defer func() { didPanic = recover() != nil }()
				_, _ = e.generate(context.Background())
			}()
			if !didPanic {
				t.Fatal("crypto panic was swallowed")
			}
			for _, raw := range retained {
				assertCleared(t, raw)
			}
		})
	}
}

func TestGenerateGoexitClearsOwnedBuffers(t *testing.T) {
	e := fixedGeneration(bytes.Repeat([]byte{0x51}, 32))
	var entropy, packed []byte
	read, decode := e.read, e.decode
	e.read = func(p []byte) (int, error) { entropy = p; return read(p) }
	e.decode = func(words string) ([]byte, error) { var err error; packed, err = decode(words); return packed, err }
	e.seed = func(string, string) ([]byte, error) { runtime.Goexit(); return nil, nil }
	done := make(chan struct{})
	returned := false
	go func() {
		defer close(done)
		_, _ = e.generate(context.Background())
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("generation did not unwind")
	}
	if returned || len(entropy) != 32 || len(packed) != 33 {
		t.Fatal("Goexit returned or skipped the intended stage")
	}
	assertCleared(t, entropy)
	assertCleared(t, packed)
}
