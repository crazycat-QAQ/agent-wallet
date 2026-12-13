// Package hdvectors supplies public, pinned standard answers to tests only.
// Production imports of this package are forbidden by TestLayerImports.
package hdvectors

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"strings"
	"testing"
)

// No network, generation or update mode: changing v1 requires explicit review.
//
//go:embed testdata/v1
var corpus embed.FS

const directory = "testdata/v1/"
const manifestSHA256 = "d26ceed4992bc09885700a15172b5a9c9494941cef49958a11796e3aae5a73c4"

type manifestFile struct {
	Path, SHA256, Source, License, Role string
	Bytes                               int
	SourcePath                          string `json:"source_path"`
	SourceURL                           string `json:"source_url"`
}

type manifest struct {
	SuiteVersion            int    `json:"suite_version"`
	BIP39Passphrase         string `json:"bip39_passphrase"`
	BIP39Languages          int    `json:"bip39_languages"`
	BIP39VectorsPerLanguage int    `json:"bip39_vectors_per_language"`
	BIP32DerivationVectors  int    `json:"bip32_derivation_vectors"`
	BIP32DerivationNodes    int    `json:"bip32_derivation_nodes"`
	BIP32InvalidEncodings   int    `json:"bip32_invalid_encodings"`
	Sources                 map[string]struct {
		Repository, Revision, Tag string
	}
	Files []manifestFile
}

// MnemonicVector contains public upstream answers, never real wallet secrets.
type MnemonicVector struct{ EntropyHex, Mnemonic, SeedHex, RootXPrv string }

type DerivationNode struct{ Path, XPub, XPrv string }
type DerivationVector struct {
	ID      string
	SeedHex string `json:"seed_hex"`
	Nodes   []DerivationNode
}
type InvalidExtendedKey struct{ ID, Encoded, Reason string }
type BIP32Suite struct {
	Vectors             []DerivationVector
	InvalidExtendedKeys []InvalidExtendedKey `json:"invalid_extended_keys"`
}

func decode[T any](t testing.TB, raw []byte) T {
	t.Helper()
	var value T
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&value); err != nil {
		t.Fatal("invalid pinned fixture structure", err)
	}
	if d.Decode(new(any)) != io.EOF {
		t.Fatal("trailing pinned fixture content")
	}
	return value
}

func read(t testing.TB, path string) []byte {
	t.Helper()
	raw, err := corpus.ReadFile(directory + path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func metadata(t testing.TB) manifest {
	t.Helper()
	raw := read(t, "manifest.json")
	if digest(raw) != manifestSHA256 {
		t.Fatal("immutable HD fixture manifest changed")
	}
	return decode[manifest](t, raw)
}

// Read verifies provenance-manifest integrity before returning independent bytes.
func Read(t testing.TB, path string) []byte {
	t.Helper()
	for _, file := range metadata(t).Files {
		if file.Path == path {
			raw := read(t, path)
			if len(raw) != file.Bytes || digest(raw) != file.SHA256 {
				t.Fatal("immutable HD fixture changed", path)
			}
			return raw
		}
	}
	t.Fatal("unlisted HD fixture", path)
	return nil
}

// Check verifies every file, including unchanged upstream source and licenses.
func Check(t testing.TB) {
	t.Helper()
	m := metadata(t)
	if m.SuiteVersion != 1 || m.BIP39Passphrase != "TREZOR" || m.BIP39Languages != 10 || m.BIP39VectorsPerLanguage != 24 || m.BIP32DerivationVectors != 4 || m.BIP32DerivationNodes != 17 || m.BIP32InvalidEncodings != 16 || len(m.Files) != 5 || len(m.Sources) != 2 {
		t.Fatal("HD fixture coverage changed")
	}
	listed := map[string]bool{"manifest.json": true}
	for _, file := range m.Files {
		if !fs.ValidPath(file.Path) || listed[file.Path] || file.SourceURL == "" || file.License == "" || m.Sources[file.Source].Revision == "" {
			t.Fatal("invalid or duplicate HD fixture provenance")
		}
		listed[file.Path] = true
		Read(t, file.Path)
	}
	err := fs.WalkDir(corpus, strings.TrimSuffix(directory, "/"), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && !listed[strings.TrimPrefix(path, directory)] {
			t.Fatal("unlisted file in immutable HD corpus", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func BIP39(t testing.TB) map[string][]MnemonicVector {
	t.Helper()
	raw := decode[map[string][][]string](t, Read(t, "upstream/trezor-vectors.json"))
	if len(raw) != 10 {
		t.Fatal("BIP-39 language coverage changed")
	}
	result := make(map[string][]MnemonicVector, len(raw))
	for language, rows := range raw {
		if len(rows) != 24 {
			t.Fatal("BIP-39 vector count changed", language)
		}
		for _, row := range rows {
			if len(row) != 4 {
				t.Fatal("BIP-39 vector shape changed")
			}
			result[language] = append(result[language], MnemonicVector{row[0], row[1], row[2], row[3]})
		}
	}
	if len(result["english"]) != 24 {
		t.Fatal("English BIP-39 vectors missing")
	}
	return result
}

func BIP32(t testing.TB) BIP32Suite {
	t.Helper()
	result := decode[BIP32Suite](t, Read(t, "bip32_vectors.json"))
	nodes := 0
	for _, vector := range result.Vectors {
		nodes += len(vector.Nodes)
	}
	if len(result.Vectors) != 4 || nodes != 17 || len(result.InvalidExtendedKeys) != 16 {
		t.Fatal("BIP-32 vector coverage changed")
	}
	return result
}
