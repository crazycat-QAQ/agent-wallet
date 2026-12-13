package bip39mnemonic

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"strings"
)

// Generator is the fixed new-wallet material generator. Its zero value is ready
// for use; no public reader, entropy, passphrase or wordlist override exists.
// It deliberately does not claim to implement the future import MnemonicCodec.
type Generator struct{}

var _ walletports.MnemonicGenerator = Generator{}

type generationEngine struct {
	read func([]byte) (int, error)
	codecEngine
}

func productionGenerationEngine() generationEngine {
	var source cryptoports.EntropySource = entropy.System{}
	return generationEngine{read: source.Read, codecEngine: productionCodecEngine()}
}

func (Generator) Generate(ctx context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
	return productionGenerationEngine().generate(ctx)
}

func (e generationEngine) generate(ctx context.Context) (result walletmodel.GeneratedMnemonicMaterial, err error) {
	completed := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if !completed || err != nil {
			result.Destroy()
			result = walletmodel.GeneratedMnemonicMaterial{}
		}
	}()
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if e.read == nil || e.encode == nil || e.decode == nil || e.seed == nil || !validUpstreamProfile() {
		return result, domaincore.ErrMnemonicGeneration
	}
	var raw [walletmodel.BIP39NewWalletEntropyBytes]byte
	defer clear(raw[:])
	n, readErr := e.read(raw[:])
	if readErr != nil || n != len(raw) {
		return result, domaincore.ErrEntropyFailure
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	result.Entropy, err = secretmodel.NewSecretBytes(raw[:])
	if err != nil {
		return result, domaincore.ErrMnemonicGeneration
	}
	words, encodeErr := e.encode(raw[:])
	// English words are <=8 ASCII bytes. Never accept aliases or unexpected
	// output sizes from a broken dependency, even though this is generated input.
	if encodeErr != nil || len(words) > 24*8+23 || !canonicalGeneratedWords(words) {
		return result, domaincore.ErrMnemonicGeneration
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	packed, decodeErr := e.decode(words)
	defer clear(packed)
	if decodeErr != nil || len(packed) != len(raw)+1 {
		return result, domaincore.ErrMnemonicGeneration
	}
	// The 256-bit profile has exactly 8 checksum bits, hence packed[:32] is
	// original entropy including leading zeros. Compare to our owned snapshot,
	// not merely the library's input buffer, to detect accidental input mutation.
	err = result.Entropy.Use(func(original []byte) error {
		checksum := sha256.Sum256(original)
		if subtle.ConstantTimeCompare(original, raw[:]) != 1 || subtle.ConstantTimeCompare(original, packed[:len(raw)]) != 1 || subtle.ConstantTimeByteEq(packed[len(raw)], checksum[0]) != 1 {
			return domaincore.ErrMnemonicGeneration
		}
		return nil
	})
	if err != nil {
		return result, domaincore.ErrMnemonicGeneration
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Only canonical generated ASCII words and the empty passphrase enter this
	// path, so NFKD is the identity.
	seed, seedErr := e.seed(words, "")
	defer clear(seed)
	if seedErr != nil || len(seed) != walletmodel.BIP39SeedBytes {
		return result, domaincore.ErrMnemonicGeneration
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	ownedWords := []byte(words)
	defer clear(ownedWords)
	result.Mnemonic, err = secretmodel.NewSecretBytes(ownedWords)
	if err != nil {
		return result, domaincore.ErrMnemonicGeneration
	}
	result.Seed, err = secretmodel.NewSecretBytes(seed)
	if err != nil || !validUpstreamProfile() {
		return result, domaincore.ErrMnemonicGeneration
	}
	result.Encoding = walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: walletmodel.BIP39EncodingV1}
	completed = true
	return result, nil
}

func canonicalGeneratedWords(words string) bool {
	parts := strings.Split(words, " ")
	if len(parts) != 24 {
		return false
	}
	for _, word := range parts {
		if len(word) == 0 {
			return false
		}
		for i := range len(word) {
			if word[i] < 'a' || word[i] > 'z' {
				return false
			}
		}
	}
	return true
}
