package canary

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScannerDetectsEachRepresentation(t *testing.T) {
	raw := []byte("SYNTHETIC-Canary-\"\n\xff\xff\xfe")
	s := New(t)
	s.Add(t, "fixture", raw)
	escaped, err := json.Marshal(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range [][]byte{raw, []byte(hex.EncodeToString(raw)), []byte(strings.ToUpper(hex.EncodeToString(raw))),
		[]byte(base64.StdEncoding.EncodeToString(raw)), []byte(base64.RawStdEncoding.EncodeToString(raw)),
		[]byte(base64.URLEncoding.EncodeToString(raw)), []byte(base64.RawURLEncoding.EncodeToString(raw)),
		[]byte(fmt.Sprint(raw)), escaped} {
		if label, _ := s.Detect(append(append([]byte("prefix:"), v...), []byte(":suffix")...)); label != "fixture" {
			t.Fatal("scanner missed an encoded canary")
		}
	}
	clear(raw) // Scanner owns its test copy.
	if label, _ := s.Detect(escaped); label != "fixture" {
		t.Fatal("scanner aliased caller input")
	}
	s.Check(t, "negative control", []byte("public metadata and unrelated ciphertext"))
	var token [32]byte
	copy(token[:], "SYNTHETIC-Token-Array-6371c429")
	s.Add(t, "token", token[:])
	numeric, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	if label, encoding := s.Detect(numeric); label != "token" || encoding != "json-array" {
		t.Fatal("scanner missed a JSON-encoded token array")
	}
}

func TestScannerWalksNestedArtifactsAndClearsCopies(t *testing.T) {
	s := &Scanner{}
	var held []byte
	t.Run("owner", func(t *testing.T) {
		s = New(t)
		s.Add(t, "fixture", []byte("SYNTHETIC-Canary-Artifact"))
		held = s.patterns[0].data
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "backup"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "backup", "walletd.db"), []byte("public"), 0600); err != nil {
			t.Fatal(err)
		}
		if seen := s.Tree(t, root); len(seen) != 1 || !seen["backup/walletd.db"] {
			t.Fatal("scanner skipped nested file")
		}
	})
	if len(s.patterns) != 0 || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("scanner retained test canary copies")
	}
}
