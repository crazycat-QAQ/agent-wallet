package bip39mnemonic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/cosmos/go-bip39"
)

// Public dependency-evaluation samples, never wallet material. These answers
// are from trezor/python-mnemonic v0.21 vectors.json (English rows 0, 8 and 11).
const publicMnemonic12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

const publicSeed12 = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"

func TestUpstreamKnownAnswersAndEntropyEncoding(t *testing.T) {
	cases := []struct {
		name, entropy, mnemonic, seed string
	}{
		{"12-zero", strings.Repeat("00", 16), publicMnemonic12, publicSeed12},
		{"24-zero", strings.Repeat("00", 32), strings.Repeat("abandon ", 23) + "art", "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"},
		{"24-high-bits", strings.Repeat("ff", 32), strings.Repeat("zoo ", 23) + "vote", "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entropy := decodePublicHex(t, tc.entropy)
			original := bytes.Clone(entropy)
			mnemonic, err := bip39.NewMnemonic(entropy)
			if err != nil || mnemonic != tc.mnemonic || !bytes.Equal(entropy, original) {
				t.Fatal("upstream mnemonic answer or input ownership differs")
			}
			seed, err := bip39.NewSeedWithErrorChecking(mnemonic, "TREZOR")
			if err != nil || !bytes.Equal(seed, decodePublicHex(t, tc.seed)) {
				t.Fatal("upstream seed differs from the public reference answer")
			}
			packed, err := bip39.MnemonicToByteArray(mnemonic)
			if err != nil || len(packed) != len(entropy)+1 {
				t.Fatal("upstream packed mnemonic is not entropy plus checksum")
			}
			// This API returns the packed ENT+CS integer, not original entropy.
			// Check preservation of leading zeros using public fixtures only.
			decoded := new(big.Int).SetBytes(packed)
			decoded.Rsh(decoded, uint(len(entropy)*8/32))
			if !bytes.Equal(decoded.FillBytes(make([]byte, len(entropy))), original) {
				t.Fatal("original entropy cannot be recovered exactly")
			}
		})
	}
}

func TestUpstreamWordMembershipDoesNotValidateChecksum(t *testing.T) {
	for _, count := range []int{12, 24} {
		mnemonic := strings.TrimSpace(strings.Repeat("abandon ", count))
		if !bip39.IsMnemonicValid(mnemonic) {
			t.Fatal("pinned upstream membership-only behavior changed; review the adapter contract")
		}
		if packed, err := bip39.MnemonicToByteArray(mnemonic); err == nil || packed != nil {
			t.Fatal("checksum-invalid mnemonic was accepted by the checked conversion")
		}
		if seed, err := bip39.NewSeedWithErrorChecking(mnemonic, ""); err == nil || seed != nil {
			t.Fatal("checksum-invalid mnemonic released a checked seed")
		}
	}
	// NewSeed is intentionally unchecked and must never be the import validator.
	if len(bip39.NewSeed("not a valid mnemonic", "")) != 64 {
		t.Fatal("pinned upstream unchecked seed behavior changed; review the adapter contract")
	}
}

func TestUpstreamSeedRequiresCallerNFKD(t *testing.T) {
	// Normalized forms are explicit literals here, not a production normalizer.
	// Answers were independently checked with Python unicodedata.normalize and
	// hashlib.pbkdf2_hmac.
	cases := []struct{ name, raw, normalized, seed string }{
		{"composed-accent", "caf\u00e9", "cafe\u0301", "af8bbd2566df7b69d926f2b09dfdbd75db6c994a3399b2cc65f928d63e3fd4e61218ee0d15f8c810be4d45e66d47b43c15a5cc753976b1666912377ff7ae9818"},
		{"compatibility-width", "ＴＲＥＺＯＲ", "TREZOR", publicSeed12},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			normalized, err := bip39.NewSeedWithErrorChecking(publicMnemonic12, tc.normalized)
			if err != nil || !bytes.Equal(normalized, decodePublicHex(t, tc.seed)) {
				t.Fatal("normalized input differs from the independent reference answer")
			}
			raw, err := bip39.NewSeedWithErrorChecking(publicMnemonic12, tc.raw)
			if err != nil || bytes.Equal(raw, normalized) {
				t.Fatal("pinned upstream NFKD behavior changed; review the adapter contract")
			}
		})
	}
}

func TestUpstreamEnglishWordlistIdentity(t *testing.T) {
	if len(bip39.WordList) != 2048 || len(bip39.ReverseWordMap) != 2048 || !sort.StringsAreSorted(bip39.WordList) {
		t.Fatal("upstream English wordlist shape differs")
	}
	for index, word := range bip39.WordList {
		if got, ok := bip39.ReverseWordMap[word]; !ok || got != index {
			t.Fatal("upstream reverse word map differs")
		}
	}
	// SHA-256 of BIP-39 english.txt, including its trailing LF.
	sum := sha256.Sum256([]byte(strings.Join(bip39.WordList, "\n") + "\n"))
	if hex.EncodeToString(sum[:]) != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatal("upstream English wordlist identity differs")
	}
}

func decodePublicHex(t testing.TB, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal("invalid public reference fixture")
	}
	return decoded
}
