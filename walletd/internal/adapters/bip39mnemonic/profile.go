package bip39mnemonic

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/cosmos/go-bip39"
)

const englishWordlistSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

// The pinned library exposes mutable public globals. First-party code must not
// change them. Check the fixed profile before/after use, without replacing any
// globals. This catches accidental configuration changes, not hostile code or
// concurrent global writes inside the same process.
func validUpstreamProfile() bool {
	if len(bip39.WordList) != 2048 || len(bip39.EnglishWordList) != 2048 || len(bip39.ReverseWordMap) != 2048 {
		return false
	}
	sum := sha256.Sum256([]byte(strings.Join(bip39.WordList, "\n") + "\n"))
	if hex.EncodeToString(sum[:]) != englishWordlistSHA256 {
		return false
	}
	for index, word := range bip39.WordList {
		if bip39.EnglishWordList[index] != word {
			return false
		}
		if got, found := bip39.ReverseWordMap[word]; !found || got != index {
			return false
		}
	}
	return fixedInteger(bip39.Last11BitsMask, 2047) && fixedInteger(bip39.RightShift11BitsDivider, 2048) && fixedInteger(bip39.BigOne, 1) && fixedInteger(bip39.BigTwo, 2)
}

func fixedInteger(value *big.Int, want int64) bool {
	return value != nil && value.IsInt64() && value.Int64() == want
}
