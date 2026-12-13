package tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedVectorManifestAndSingleSource(t *testing.T) {
	root := "../../protocol/testdata/v1"
	raw, e := os.ReadFile(filepath.Join(root, "manifest_v1.json"))
	if e != nil {
		t.Fatal(e)
	}
	var manifest struct {
		SuiteVersion, Profile, SignatureMode, SigningHashRule, ProofHashRule, KeyIDRule string
		MessageKinds                                                                    []string
		Files                                                                           []struct {
			File, SHA256Hex string
			Historical      bool
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&manifest); e != nil {
		t.Fatal(e)
	}
	if d.Decode(new(any)) != io.EOF || manifest.SuiteVersion != "1" || manifest.Profile != "RFC8949-length-first/no-float/no-tag/v1" || len(manifest.Files) != 8 {
		t.Fatal("shared manifest contract changed")
	}
	if len(manifest.MessageKinds) != 4 || manifest.SignatureMode == "" || manifest.SigningHashRule == "" || manifest.ProofHashRule == "" || manifest.KeyIDRule == "" {
		t.Fatal("missing cross-language rules")
	}
	expected := map[string]bool{"canonical_messages_v1.json": true, "ed25519_v1.json": true, "instance_init_v1.json": true, "credential_rotation_v1.json": true, "authenticated_proofs_v1.json": true, "replay_bindings_v1.json": true, "body_inputs_v1.json": false, "rejection_vectors_v1.json": false}
	seen := map[string]bool{}
	for _, file := range manifest.Files {
		historical, ok := expected[file.File]
		if !ok || file.Historical != historical || seen[file.File] || filepath.Base(file.File) != file.File {
			t.Fatal("unknown, duplicate or misclassified fixture")
		}
		seen[file.File] = true
		raw, e := os.ReadFile(filepath.Join(root, file.File))
		if e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != file.SHA256Hex {
			t.Fatal("shared fixture checksum changed", file.File)
		}
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" && entry.Name() != "manifest_v1.json" && !seen[entry.Name()] {
			t.Fatal("unlisted shared fixture", entry.Name())
		}
	}
	// No adapter-local answer copies may silently become a second authority.
	for _, old := range []string{
		"../internal/adapters/canonicalcbor/testdata/canonical_messages_v1.json",
		"../internal/adapters/canonicalcbor/testdata/instance_init_v1.json",
		"../internal/adapters/canonicalcbor/testdata/credential_rotation_v1.json",
		"../internal/adapters/identity/testdata/ed25519_v1.json",
		"../internal/application/testdata/authenticated_proofs_v1.json",
		"../internal/application/testdata/replay_bindings_v1.json",
	} {
		if _, e := os.Stat(old); !os.IsNotExist(e) {
			t.Fatal("duplicate or unreadable old fixture path", old)
		}
	}
}
