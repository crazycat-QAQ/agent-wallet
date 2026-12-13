package bip39mnemonic

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha512"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
	"strings"
	"testing"
)

func codecSecret(t testing.TB, raw []byte) secretmodel.SecretBytes {
	t.Helper()
	secret, err := secretmodel.NewSecretBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	return secret
}

func secretEqual(t testing.TB, actual secretmodel.SecretBytes, expected []byte) {
	t.Helper()
	if err := actual.Use(func(raw []byte) error {
		if !bytes.Equal(raw, expected) {
			t.Fatal("secret result differs from reference")
		}
		return nil
	}); err != nil {
		t.Fatal("expected secret is unavailable")
	}
}

func standardSeed(t testing.TB, words, normalizedPass string) []byte {
	t.Helper()
	seed, err := pbkdf2.Key(sha512.New, words, []byte("mnemonic"+normalizedPass), 2048, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(seed) })
	return seed
}

func assertCodecFailure(t testing.TB, secret secretmodel.SecretBytes, err, expected error) {
	t.Helper()
	if err != expected || secret.Len() != 0 {
		t.Fatal("codec failure released data or wrong error")
	}
	if err := secret.Use(func([]byte) error { t.Fatal("failed codec output usable"); return nil }); err != domaincore.ErrSecretDestroyed {
		t.Fatal("codec did not return an empty secret on failure")
	}
}

func assertZeroImport(t testing.TB, material walletmodel.ImportedMnemonicMaterial) {
	t.Helper()
	if material.Encoding != (walletmodel.MnemonicFormat{}) || material.Entropy.Len() != 0 || material.Mnemonic.Len() != 0 || material.Seed.Len() != 0 || material.Passphrase != nil {
		t.Fatal("import failure released partial material")
	}
}

func TestOfficialCodecImportAndExportVectors(t *testing.T) {
	codec := BIP39MnemonicCodec{}
	if codec.Format().Validate() != nil {
		t.Fatal("unexpected codec profile")
	}
	accepted, rejected := 0, 0
	for i, vector := range hdvectors.BIP39(t)["english"] {
		t.Run(fmt.Sprintf("english-%02d", i), func(t *testing.T) {
			entropy := decodePublicHex(t, vector.EntropyHex)
			input := codecSecret(t, entropy)
			words := codecSecret(t, []byte(vector.Mnemonic))
			pass := codecSecret(t, []byte("TREZOR"))
			encoded, encodeErr := codec.EncodeEntropy(context.Background(), input)
			defer encoded.Destroy()
			decoded, decodeErr := codec.DecodeMnemonic(context.Background(), words)
			defer decoded.Destroy()
			seed, seedErr := codec.DeriveSeed(context.Background(), words, &pass)
			defer seed.Destroy()
			material, importErr := (Importer{}).Import(context.Background(), words, &pass)
			defer material.Destroy()
			if len(entropy) == 24 {
				rejected++
				assertCodecFailure(t, encoded, encodeErr, domaincore.ErrInvalidArgument)
				assertCodecFailure(t, decoded, decodeErr, domaincore.ErrInvalidMnemonic)
				assertCodecFailure(t, seed, seedErr, domaincore.ErrInvalidMnemonic)
				if importErr != domaincore.ErrInvalidMnemonic {
					t.Fatal("18 words imported")
				}
				assertZeroImport(t, material)
				return
			}
			accepted++
			if encodeErr != nil || decodeErr != nil || seedErr != nil || importErr != nil {
				t.Fatal("official supported input failed")
			}
			secretEqual(t, encoded, []byte(vector.Mnemonic))
			secretEqual(t, decoded, entropy)
			secretEqual(t, seed, decodePublicHex(t, vector.SeedHex))
			secretEqual(t, material.Entropy, entropy)
			secretEqual(t, material.Mnemonic, []byte(vector.Mnemonic))
			secretEqual(t, material.Seed, decodePublicHex(t, vector.SeedHex))
			if material.Passphrase == nil || material.Encoding != codec.Format() {
				t.Fatal("import lost format or non-empty passphrase")
			}
			secretEqual(t, *material.Passphrase, []byte("TREZOR"))
			// Normal success and result destruction never consume caller inputs.
			material.Destroy()
			secretEqual(t, words, []byte(vector.Mnemonic))
			secretEqual(t, pass, []byte("TREZOR"))
		})
	}
	if accepted != 16 || rejected != 8 {
		t.Fatal("official codec coverage changed")
	}
}

func TestImportCanonicalizesOnlyMnemonicSeparators(t *testing.T) {
	fullwidth := strings.Map(func(r rune) rune {
		if r == ' ' {
			return '\u3000'
		}
		return r + 0xFEE0
	}, publicMnemonic12)
	inputs := []string{
		publicMnemonic12,
		" \t" + strings.ReplaceAll(publicMnemonic12, " ", " \r\n\t\u3000") + "\n ",
		strings.ReplaceAll(publicMnemonic12, " ", "\u0085\u1680\u2003\u2028\u2029\u205f"),
		fullwidth,
	}
	for i, input := range inputs {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			words := codecSecret(t, []byte(input))
			material, err := (Importer{}).Import(context.Background(), words, nil)
			if err != nil {
				t.Fatal("valid whitespace/compatibility input rejected")
			}
			defer material.Destroy()
			secretEqual(t, material.Mnemonic, []byte(publicMnemonic12))
			secretEqual(t, material.Entropy, make([]byte, 16))
			secretEqual(t, material.Seed, standardSeed(t, publicMnemonic12, ""))
			if material.Passphrase != nil {
				t.Fatal("absent passphrase became present")
			}
			secretEqual(t, words, []byte(input))
		})
	}
}

func TestCodecNFKDAndPassphraseWhitespace(t *testing.T) {
	cases := []struct{ name, raw, normalized, knownSeed string }{
		{"accent", "caf\u00e9", "cafe\u0301", "af8bbd2566df7b69d926f2b09dfdbd75db6c994a3399b2cc65f928d63e3fd4e61218ee0d15f8c810be4d45e66d47b43c15a5cc753976b1666912377ff7ae9818"},
		{"decomposed-accent", "cafe\u0301", "cafe\u0301", ""},
		{"compatibility-width", "ＴＲＥＺＯＲ", "TREZOR", publicSeed12},
		{"angstrom", "\u212b", "A\u030a", ""},
		{"ligature", "\ufb03", "ffi", ""},
		{"whitespace", " \t café\u00a0 ", " \t cafe\u0301  ", ""},
		{"spaces-only", "  ", "  ", ""},
		{"line-break", "x\r\n\t", "x\r\n\t", ""},
		{"nul", "a\x00b", "a\x00b", ""},
		{"emoji", "🔒", "🔒", ""},
		{"literal-cgj", "a\u034fb", "a\u034fb", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			words := codecSecret(t, []byte(publicMnemonic12))
			pass := codecSecret(t, []byte(tc.raw))
			expected := standardSeed(t, publicMnemonic12, tc.normalized)
			if tc.knownSeed != "" && !bytes.Equal(expected, decodePublicHex(t, tc.knownSeed)) {
				t.Fatal("independent reference differs from fixed answer")
			}
			seed, err := (BIP39MnemonicCodec{}).DeriveSeed(context.Background(), words, &pass)
			if err != nil {
				t.Fatal("valid passphrase rejected")
			}
			defer seed.Destroy()
			secretEqual(t, seed, expected)
			material, err := (Importer{}).Import(context.Background(), words, &pass)
			if err != nil {
				t.Fatal("valid import rejected")
			}
			defer material.Destroy()
			secretEqual(t, material.Seed, expected)
			if material.Passphrase == nil {
				t.Fatal("non-empty passphrase silently removed")
			}
			secretEqual(t, *material.Passphrase, []byte(tc.normalized))
			secretEqual(t, pass, []byte(tc.raw))
			if tc.name == "spaces-only" && bytes.Equal(expected, standardSeed(t, publicMnemonic12, "")) {
				t.Fatal("spaces were trimmed to empty")
			}
		})
	}
}

func TestCodecRejectsBadMnemonicAndPreservesInputs(t *testing.T) {
	for i, input := range [][]byte{
		[]byte("not a mnemonic"), []byte(strings.Repeat("abandon ", 11) + "abandon"),
		[]byte(strings.Repeat("PRIVATECANARY ", 11) + "about"), []byte(strings.ToUpper(publicMnemonic12)),
		[]byte(strings.ReplaceAll(publicMnemonic12, " ", "\u200b")), []byte(publicMnemonic12 + "\x00"),
		[]byte(strings.Repeat("abandon ", 14) + "address"), []byte(strings.Repeat("abandon ", 20) + "address"),
		[]byte(strings.Repeat(" ", walletmodel.MaxMnemonicInputBytes+1)), {0xff, 0xfe},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			words := codecSecret(t, input)
			for _, call := range []func() (secretmodel.SecretBytes, error){
				func() (secretmodel.SecretBytes, error) {
					return (BIP39MnemonicCodec{}).DecodeMnemonic(context.Background(), words)
				},
				func() (secretmodel.SecretBytes, error) {
					return (BIP39MnemonicCodec{}).DeriveSeed(context.Background(), words, nil)
				},
			} {
				result, err := call()
				assertCodecFailure(t, result, err, domaincore.ErrInvalidMnemonic)
			}
			material, err := (Importer{}).Import(context.Background(), words, nil)
			if err != domaincore.ErrInvalidMnemonic {
				t.Fatal("bad mnemonic imported")
			}
			assertZeroImport(t, material)
			secretEqual(t, words, input)
		})
	}
}

func TestCodecPassphraseAndInputBounds(t *testing.T) {
	codec := BIP39MnemonicCodec{}
	words := codecSecret(t, []byte(publicMnemonic12))
	for _, raw := range [][]byte{bytes.Repeat([]byte{'x'}, walletmodel.MaxBIP39PassphraseBytes+1), {0xff}, []byte(strings.Repeat("\ufdfa", 200))} {
		pass := codecSecret(t, raw)
		seed, err := codec.DeriveSeed(context.Background(), words, &pass)
		assertCodecFailure(t, seed, err, domaincore.ErrInvalidBIP39Passphrase)
		material, err := (Importer{}).Import(context.Background(), words, &pass)
		if err != domaincore.ErrInvalidBIP39Passphrase {
			t.Fatal("invalid passphrase imported")
		}
		assertZeroImport(t, material)
		secretEqual(t, pass, raw)
	}
	largePass := codecSecret(t, bytes.Repeat([]byte{' '}, walletmodel.MaxBIP39PassphraseBytes))
	seed, err := codec.DeriveSeed(context.Background(), words, &largePass)
	if err != nil {
		t.Fatal("maximum permitted passphrase rejected")
	}
	defer seed.Destroy()
	secretEqual(t, seed, standardSeed(t, publicMnemonic12, strings.Repeat(" ", walletmodel.MaxBIP39PassphraseBytes)))
	maxWords := codecSecret(t, []byte(strings.Repeat(" ", walletmodel.MaxMnemonicInputBytes-len(publicMnemonic12))+publicMnemonic12))
	entropy, err := codec.DecodeMnemonic(context.Background(), maxWords)
	if err != nil {
		t.Fatal("maximum permitted mnemonic input rejected")
	}
	defer entropy.Destroy()
	secretEqual(t, entropy, make([]byte, 16))
	for _, size := range []int{1, 15, 17, 20, 24, 28, 33} {
		input := codecSecret(t, make([]byte, size))
		result, err := codec.EncodeEntropy(context.Background(), input)
		assertCodecFailure(t, result, err, domaincore.ErrInvalidArgument)
	}
}

func TestCodecDestroyedBusyAndAliasedInputs(t *testing.T) {
	codec := BIP39MnemonicCodec{}
	words := codecSecret(t, []byte(publicMnemonic12))
	var missing secretmodel.SecretBytes
	for _, pass := range []*secretmodel.SecretBytes{&missing, func() *secretmodel.SecretBytes {
		value := codecSecret(t, []byte("pass"))
		value.Destroy()
		return &value
	}()} {
		seed, err := codec.DeriveSeed(context.Background(), words, pass)
		assertCodecFailure(t, seed, err, domaincore.ErrSecretDestroyed)
		material, err := (Importer{}).Import(context.Background(), words, pass)
		if err != domaincore.ErrSecretDestroyed {
			t.Fatal("destroyed passphrase became empty")
		}
		assertZeroImport(t, material)
	}
	seed, err := codec.DeriveSeed(context.Background(), words, &words)
	assertCodecFailure(t, seed, err, domaincore.ErrSecretInUse)
	pass := codecSecret(t, []byte("pass"))
	if err := pass.Use(func([]byte) error {
		seed, err := codec.DeriveSeed(context.Background(), words, &pass)
		assertCodecFailure(t, seed, err, domaincore.ErrSecretInUse)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	secretEqual(t, words, []byte(publicMnemonic12))
	secretEqual(t, pass, []byte("pass"))
	decoded, err := codec.DecodeMnemonic(context.Background(), missing)
	assertCodecFailure(t, decoded, err, domaincore.ErrSecretDestroyed)
	encoded, err := codec.EncodeEntropy(context.Background(), missing)
	assertCodecFailure(t, encoded, err, domaincore.ErrSecretDestroyed)
}
