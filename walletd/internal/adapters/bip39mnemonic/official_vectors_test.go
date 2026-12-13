package bip39mnemonic

import (
	"bytes"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/cosmos/go-bip39"

	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
)

// Complete English reference corpus, including 18 words for library conformance
// only. The production codec remains restricted to approved 12/24-word inputs.
func TestOfficialBIP39EnglishVectors(t *testing.T) {
	counts := map[int]int{}
	for i, vector := range hdvectors.BIP39(t)["english"] {
		counts[len(strings.Fields(vector.Mnemonic))]++
		t.Run(fmt.Sprintf("english-%02d", i), func(t *testing.T) {
			entropy := decodePublicHex(t, vector.EntropyHex)
			original := bytes.Clone(entropy)
			mnemonic, err := bip39.NewMnemonic(entropy)
			if err != nil || mnemonic != vector.Mnemonic || !bytes.Equal(entropy, original) {
				t.Fatal("entropy-to-mnemonic differs from the official answer")
			}
			seed, err := bip39.NewSeedWithErrorChecking(vector.Mnemonic, "TREZOR")
			if err != nil || !bytes.Equal(seed, decodePublicHex(t, vector.SeedHex)) {
				t.Fatal("mnemonic-to-seed differs from the official answer")
			}
			packed, err := bip39.MnemonicToByteArray(vector.Mnemonic)
			if err != nil || len(packed) != len(entropy)+1 {
				t.Fatal("checked mnemonic conversion failed")
			}
			decoded := new(big.Int).SetBytes(packed)
			decoded.Rsh(decoded, uint(len(entropy)*8/32))
			if !bytes.Equal(decoded.FillBytes(make([]byte, len(entropy))), original) {
				t.Fatal("entropy round trip lost bits or leading zeros")
			}
		})
	}
	if len(counts) != 3 || counts[12] != 8 || counts[18] != 8 || counts[24] != 8 {
		t.Fatal("English official vector coverage changed")
	}
}

func TestOfficialBIP39EnglishWordlist(t *testing.T) {
	if !bytes.Equal([]byte(strings.Join(bip39.WordList, "\n")+"\n"), hdvectors.Read(t, "upstream/english.txt")) {
		t.Fatal("library English wordlist differs from pinned reference bytes")
	}
}
