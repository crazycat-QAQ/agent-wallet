package bip39mnemonic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	bip39 "github.com/cosmos/go-bip39"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

// BIP39MnemonicCodec is a fixed English codec with no caller-selected profile.
// It never exports plaintext strings, third-party values or unchecked seeds.
type BIP39MnemonicCodec struct{}

var _ walletports.MnemonicCodec = BIP39MnemonicCodec{}

type codecEngine struct {
	encode func([]byte) (string, error)
	decode func(string) ([]byte, error)
	seed   func(string, string) ([]byte, error)
}

func productionCodecEngine() codecEngine {
	return codecEngine{bip39.NewMnemonic, bip39.MnemonicToByteArray, bip39.NewSeedWithErrorChecking}
}

func (BIP39MnemonicCodec) Format() walletmodel.MnemonicFormat {
	return walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: walletmodel.BIP39EncodingV1}
}

func (BIP39MnemonicCodec) EncodeEntropy(ctx context.Context, entropy secretmodel.SecretBytes) (secretmodel.SecretBytes, error) {
	return productionCodecEngine().encodeEntropy(ctx, entropy)
}

func (BIP39MnemonicCodec) DecodeMnemonic(ctx context.Context, words secretmodel.SecretBytes) (secretmodel.SecretBytes, error) {
	return productionCodecEngine().decodeMnemonic(ctx, words)
}

func (BIP39MnemonicCodec) DeriveSeed(ctx context.Context, words secretmodel.SecretBytes, passphrase *secretmodel.SecretBytes) (secretmodel.SecretBytes, error) {
	return productionCodecEngine().deriveSeed(ctx, words, passphrase)
}

func codecError(err error) error {
	switch err {
	case nil, context.Canceled, context.DeadlineExceeded, domaincore.ErrInvalidArgument,
		domaincore.ErrSecretDestroyed, domaincore.ErrSecretInUse, domaincore.ErrInvalidMnemonic,
		domaincore.ErrInvalidBIP39Passphrase, domaincore.ErrMnemonicCodec:
		return err
	default:
		return domaincore.ErrMnemonicCodec
	}
}

func finishCodec(ctx context.Context, result *secretmodel.SecretBytes, err *error, completed *bool) {
	if ctx != nil && ctx.Err() != nil {
		*err = ctx.Err()
	}
	*err = codecError(*err)
	if !*completed || *err != nil {
		result.Destroy()
		*result = secretmodel.SecretBytes{}
	}
}

func (e codecEngine) ready(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.encode == nil || e.decode == nil || e.seed == nil || !validUpstreamProfile() || !validNormalizationProfile() {
		return domaincore.ErrMnemonicCodec
	}
	return nil
}

func (e codecEngine) encodeEntropy(ctx context.Context, entropy secretmodel.SecretBytes) (result secretmodel.SecretBytes, err error) {
	completed := false
	defer finishCodec(ctx, &result, &err, &completed)
	if err = e.ready(ctx); err != nil {
		return result, err
	}
	err = entropy.Use(func(raw []byte) error {
		if len(raw) != 16 && len(raw) != 32 {
			return domaincore.ErrInvalidArgument
		}
		// Shield caller-owned bytes from accidental mutation inside the library.
		work := bytes.Clone(raw)
		defer clear(work)
		words, encodeErr := e.encode(work)
		count := len(raw) * 3 / 4
		if encodeErr != nil || len(words) > count*9-1 || subtle.ConstantTimeCompare(raw, work) != 1 {
			return domaincore.ErrMnemonicCodec
		}
		ownedWords := []byte(words)
		defer clear(ownedWords)
		if !canonicalEnglishWords(ownedWords, count) {
			return domaincore.ErrMnemonicCodec
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		decoded, err := e.decodeCanonical(ctx, ownedWords)
		defer clear(decoded)
		if err != nil || subtle.ConstantTimeCompare(raw, decoded) != 1 {
			return domaincore.ErrMnemonicCodec
		}
		result, err = secretmodel.NewSecretBytes(ownedWords)
		if err != nil {
			return domaincore.ErrMnemonicCodec
		}
		if !validUpstreamProfile() {
			return domaincore.ErrMnemonicCodec
		}
		return ctx.Err()
	})
	completed = true
	return result, err
}

// withInputs keeps both original secrets borrowed through validation and KDF.
// Destroy during use revokes the result; no input is retained or destroyed on a
// normal error. Reusing one SecretBytes as both inputs fails SECRET_IN_USE.
func (e codecEngine) withInputs(ctx context.Context, words secretmodel.SecretBytes, passphrase *secretmodel.SecretBytes, use func([]byte, []byte) error) error {
	if err := e.ready(ctx); err != nil {
		return err
	}
	return words.Use(func(raw []byte) error {
		canonical, err := canonicalMnemonic(raw)
		defer clear(canonical)
		if err != nil {
			return err
		}
		invoke := func(pass []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := use(canonical, pass); err != nil {
				return err
			}
			if !validUpstreamProfile() {
				return domaincore.ErrMnemonicCodec
			}
			return ctx.Err()
		}
		if passphrase == nil {
			return invoke(nil)
		}
		return passphrase.Use(func(rawPass []byte) error {
			normalized, err := normalizeBIP39(rawPass, walletmodel.MaxBIP39PassphraseBytes, domaincore.ErrInvalidBIP39Passphrase)
			defer clear(normalized)
			if err != nil {
				return err
			}
			return invoke(normalized)
		})
	})
}

func (e codecEngine) decodeMnemonic(ctx context.Context, words secretmodel.SecretBytes) (result secretmodel.SecretBytes, err error) {
	completed := false
	defer finishCodec(ctx, &result, &err, &completed)
	err = e.withInputs(ctx, words, nil, func(canonical, _ []byte) error {
		entropy, err := e.decodeCanonical(ctx, canonical)
		defer clear(entropy)
		if err != nil {
			return err
		}
		result, err = secretmodel.NewSecretBytes(entropy)
		return err
	})
	completed = true
	return result, err
}

func (e codecEngine) deriveSeed(ctx context.Context, words secretmodel.SecretBytes, passphrase *secretmodel.SecretBytes) (result secretmodel.SecretBytes, err error) {
	completed := false
	defer finishCodec(ctx, &result, &err, &completed)
	err = e.withInputs(ctx, words, passphrase, func(canonical, pass []byte) error {
		entropy, err := e.decodeCanonical(ctx, canonical)
		defer clear(entropy)
		if err != nil {
			return err
		}
		seed, err := e.checkedSeed(ctx, canonical, pass)
		defer clear(seed)
		if err != nil {
			return err
		}
		result, err = secretmodel.NewSecretBytes(seed)
		return err
	})
	completed = true
	return result, err
}

func (e codecEngine) decodeCanonical(ctx context.Context, canonical []byte) ([]byte, error) {
	wordCount := bytes.Count(canonical, []byte{' '}) + 1
	if (wordCount != 12 && wordCount != 24) || !canonicalEnglishWords(canonical, wordCount) {
		return nil, domaincore.ErrInvalidMnemonic
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	packed, err := e.decode(string(canonical))
	defer clear(packed)
	entropyBytes := wordCount * 4 / 3
	if err != nil || len(packed) != entropyBytes+1 {
		return nil, domaincore.ErrInvalidMnemonic
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	checksumBits := uint(entropyBytes / 4)
	mask := byte((1 << checksumBits) - 1)
	if packed[0]&^mask != 0 {
		return nil, domaincore.ErrInvalidMnemonic
	}
	original := make([]byte, entropyBytes)
	accepted := false
	defer func() {
		if !accepted {
			clear(original)
		}
	}()
	for i := range original {
		if checksumBits == 8 {
			original[i] = packed[i]
		} else {
			original[i] = packed[i]<<4 | packed[i+1]>>4
		}
	}
	checksum := sha256.Sum256(original)
	defer clear(checksum[:])
	if subtle.ConstantTimeByteEq(packed[entropyBytes]&mask, checksum[0]>>(8-checksumBits)) != 1 {
		return nil, domaincore.ErrInvalidMnemonic
	}
	work := bytes.Clone(original)
	defer clear(work)
	expected, encodeErr := e.encode(work)
	if encodeErr != nil || len(expected) != len(canonical) || subtle.ConstantTimeCompare(original, work) != 1 {
		return nil, domaincore.ErrInvalidMnemonic
	}
	expectedBytes := []byte(expected)
	defer clear(expectedBytes)
	if !bytes.Equal(expectedBytes, canonical) {
		return nil, domaincore.ErrInvalidMnemonic
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	accepted = true
	return original, nil
}

func (e codecEngine) checkedSeed(ctx context.Context, canonical, pass []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seed, err := e.seed(string(canonical), string(pass))
	if err != nil || len(seed) != walletmodel.BIP39SeedBytes {
		clear(seed)
		return nil, domaincore.ErrMnemonicCodec
	}
	if err := ctx.Err(); err != nil {
		clear(seed)
		return nil, err
	}
	return seed, nil
}

func canonicalEnglishWords(raw []byte, count int) bool {
	if len(raw) > count*8+count-1 {
		return false
	}
	words := bytes.Split(raw, []byte{' '})
	if len(words) != count {
		return false
	}
	for _, word := range words {
		if len(word) == 0 {
			return false
		}
		for _, char := range word {
			if char < 'a' || char > 'z' {
				return false
			}
		}
		if _, found := bip39.ReverseWordMap[string(word)]; !found {
			return false
		}
	}
	return true
}
