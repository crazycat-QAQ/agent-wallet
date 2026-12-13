package bip39mnemonic

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"golang.org/x/text/unicode/norm"
	"unicode/utf8"
)

// x/text v0.42.0 selects Unicode 15 tables before Go 1.27 and Unicode 17
// afterwards. Encoding v1 accepts the shared normalization profile, preventing
// a toolchain update from silently changing a passphrase's wallet. These 119
// scalars (30 ranges) differ in NFKD decomposition, CCC or boundary properties
// between those exact tables. They are rejected under BOTH toolchains.
var normalizationDifferences = [...]struct{ first, last rune }{
	{0x897, 0x897}, {0x1ACF, 0x1ADD}, {0x1AE0, 0x1AEB}, {0xA7F1, 0xA7F1},
	{0x105C9, 0x105C9}, {0x105D2, 0x105D2}, {0x105DA, 0x105DA}, {0x105E4, 0x105E4},
	{0x10D69, 0x10D6D}, {0x10EFA, 0x10EFB}, {0x11382, 0x11385}, {0x1138B, 0x1138B},
	{0x1138E, 0x1138E}, {0x11390, 0x11391}, {0x113B8, 0x113B8}, {0x113BB, 0x113BB},
	{0x113C2, 0x113C2}, {0x113C5, 0x113C5}, {0x113C7, 0x113C9}, {0x113CE, 0x113D0},
	{0x1611E, 0x16129}, {0x1612F, 0x1612F}, {0x16D63, 0x16D63}, {0x16D67, 0x16D6A},
	{0x1CCD6, 0x1CCF9}, {0x1E5EE, 0x1E5EF}, {0x1E6E3, 0x1E6E3}, {0x1E6E6, 0x1E6E6},
	{0x1E6EE, 0x1E6EF}, {0x1E6F5, 0x1E6F5},
}

func validNormalizationProfile() bool { return norm.Version == "15.0.0" || norm.Version == "17.0.0" }

func unstableNormalizationRune(r rune) bool {
	for _, span := range normalizationDifferences {
		if r < span.first {
			return false
		}
		if r <= span.last {
			return true
		}
	}
	return false
}

func normalizeBIP39(raw []byte, limit int, invalid domaincore.SecretErrorCode) ([]byte, error) {
	return normalizeOwned(raw, limit, invalid, func(input []byte) []byte { return norm.NFKD.Append(nil, input...) })
}

// The private seam verifies cleanup of rejected normalizer outputs in tests.
func normalizeOwned(raw []byte, limit int, invalid domaincore.SecretErrorCode, normalize func([]byte) []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return nil, invalid
	}
	for offset := 0; offset < len(raw); {
		r, size := utf8.DecodeRune(raw[offset:])
		if unstableNormalizationRune(r) {
			return nil, invalid
		}
		offset += size
	}
	// Append with an empty destination owns its output even when raw is already
	// normalized. Bytes(raw) could return raw itself and must not be used here.
	result := normalize(raw)
	accepted := false
	defer func() {
		if !accepted {
			clear(result)
		}
	}()
	if len(result) == 0 || len(result) > limit {
		return nil, invalid
	}
	// x/text inserts CGJ for stream safety on long non-starter sequences. That
	// insertion is not BIP-39 NFKD: refuse instead of deriving a different wallet.
	// NFKD preserves existing CGJs; literal user-supplied CGJs are not stripped.
	joiner := []byte(norm.GraphemeJoiner)
	if bytes.Count(result, joiner) != bytes.Count(raw, joiner) {
		return nil, invalid
	}
	accepted = true
	return result, nil
}

func canonicalMnemonic(raw []byte) ([]byte, error) {
	normalized, err := normalizeBIP39(raw, walletmodel.MaxMnemonicInputBytes, domaincore.ErrInvalidMnemonic)
	defer clear(normalized)
	if err != nil {
		return nil, err
	}
	fields := bytes.FieldsFunc(normalized, mnemonicSpace)
	if len(fields) != 12 && len(fields) != 24 {
		return nil, domaincore.ErrInvalidMnemonic
	}
	canonical := bytes.Join(fields, []byte{' '})
	if !canonicalEnglishWords(canonical, len(fields)) {
		clear(canonical)
		return nil, domaincore.ErrInvalidMnemonic
	}
	return canonical, nil
}

// Fixed Unicode White_Space set. Only mnemonic delimiters are collapsed; the
// passphrase never goes through this function, TrimSpace, Fields or case folding.
func mnemonicSpace(r rune) bool {
	return r >= '\t' && r <= '\r' || r == ' ' || r == 0x85 || r == 0xA0 || r == 0x1680 ||
		r >= 0x2000 && r <= 0x200A || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000
}
