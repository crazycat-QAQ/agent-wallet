package bip39mnemonic

import (
	"bytes"
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"golang.org/x/text/unicode/norm"
	"strings"
	"testing"
)

func TestNFKDRejectsStreamSafeInsertion(t *testing.T) {
	words := codecSecret(t, []byte(publicMnemonic12))
	for _, tc := range []struct {
		raw      string
		accepted bool
	}{
		{"a" + strings.Repeat("\u0300", 30), true},
		{"a" + strings.Repeat("\u0300", 31), false},
		{"á" + strings.Repeat("\u0300", 29), true},
		{"á" + strings.Repeat("\u0300", 30), false},
		{strings.Repeat("\u0344", 15), true},
		{strings.Repeat("\u0344", 16), false},
		{"a" + strings.Repeat("\u0300", 30) + "\u034f" + strings.Repeat("\u0300", 30), true},
	} {
		pass := codecSecret(t, []byte(tc.raw))
		seed, err := (BIP39MnemonicCodec{}).DeriveSeed(context.Background(), words, &pass)
		defer seed.Destroy()
		if !tc.accepted {
			assertCodecFailure(t, seed, err, domaincore.ErrInvalidBIP39Passphrase)
			continue
		}
		if err != nil {
			t.Fatal("standard-compatible NFKD sequence rejected")
		}
		normalized := norm.NFKD.String(tc.raw)
		if strings.Count(normalized, norm.GraphemeJoiner) != strings.Count(tc.raw, norm.GraphemeJoiner) {
			t.Fatal("accepted normalization inserted a CGJ")
		}
		secretEqual(t, seed, standardSeed(t, publicMnemonic12, normalized))
		secretEqual(t, pass, []byte(tc.raw))
	}
}

func TestNormalizationProfileRejectsToolchainDifferences(t *testing.T) {
	if !validNormalizationProfile() {
		t.Fatal("Unicode tables changed; review encoding v1")
	}
	count := 0
	var previous rune
	for _, span := range normalizationDifferences {
		if span.first <= previous || span.last < span.first {
			t.Fatal("invalid Unicode compatibility ranges")
		}
		for r := span.first; r <= span.last; r++ {
			count++
			result, err := normalizeBIP39([]byte(string(r)), walletmodel.MaxBIP39PassphraseBytes, domaincore.ErrInvalidBIP39Passphrase)
			if err != domaincore.ErrInvalidBIP39Passphrase || result != nil {
				t.Fatal("toolchain-sensitive scalar accepted")
			}
		}
		previous = span.last
	}
	if count != 119 || len(normalizationDifferences) != 30 {
		t.Fatal("normalization compatibility profile changed")
	}
}

func TestNormalizerOwnsOutputAndClearsRejectedBuffers(t *testing.T) {
	raw := []byte("already-normalized")
	result, err := normalizeBIP39(raw, 64, domaincore.ErrInvalidBIP39Passphrase)
	if err != nil || !bytes.Equal(result, raw) {
		t.Fatal("valid normalization failed")
	}
	result[0] = 'x'
	if raw[0] != 'a' {
		t.Fatal("normalizer returned caller-owned input")
	}
	clear(result)
	for _, output := range [][]byte{bytes.Repeat([]byte{'x'}, 65), []byte("a\u034f")} {
		result, err := normalizeOwned([]byte("a"), 64, domaincore.ErrInvalidBIP39Passphrase, func([]byte) []byte { return output })
		if err != domaincore.ErrInvalidBIP39Passphrase || result != nil {
			t.Fatal("unsafe normalized output accepted")
		}
		assertCleared(t, output)
	}
}
