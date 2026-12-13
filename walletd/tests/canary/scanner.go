// Package canary is test-only support for detecting known synthetic secrets.
// Production packages must not import anything under tests (architecture_test).
package canary

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type pattern struct {
	label, encoding string
	data            []byte
}

// Scanner keeps test-owned copies, never writes secrets to disk, and reports
// only labels/encoding names. It is not a general secret detector or heap scan.
type Scanner struct{ patterns []pattern }

func New(t testing.TB) *Scanner {
	t.Helper()
	s := &Scanner{}
	t.Cleanup(func() {
		for _, p := range s.patterns {
			clear(p.data)
		}
		s.patterns = nil
	})
	return s
}

func (s *Scanner) Add(t testing.TB, label string, raw []byte) {
	t.Helper()
	if len(raw) < 16 {
		t.Fatal("canary must have at least 16 bytes to avoid accidental matches")
	}
	escaped, err := json.Marshal(string(raw))
	if err != nil {
		t.Fatal("cannot encode test canary")
	}
	defer clear(escaped)
	// JSON encodes [32]byte tokens as numeric arrays, unlike []byte's base64.
	numeric := []byte{'['}
	for i, b := range raw {
		if i != 0 {
			numeric = append(numeric, ',')
		}
		numeric = strconv.AppendUint(numeric, uint64(b), 10)
	}
	numeric = append(numeric, ']')
	defer clear(numeric)
	for encoding, data := range map[string][]byte{
		"raw":            raw,
		"hex":            []byte(hex.EncodeToString(raw)),
		"HEX":            []byte(strings.ToUpper(hex.EncodeToString(raw))),
		"base64":         []byte(base64.StdEncoding.EncodeToString(raw)),
		"base64-raw":     []byte(base64.RawStdEncoding.EncodeToString(raw)),
		"base64-url":     []byte(base64.URLEncoding.EncodeToString(raw)),
		"base64-url-raw": []byte(base64.RawURLEncoding.EncodeToString(raw)),
		"byte-array":     []byte(fmt.Sprint(raw)),
		"json-array":     numeric,
		"json-string":    escaped[1 : len(escaped)-1],
	} {
		s.patterns = append(s.patterns, pattern{label, encoding, bytes.Clone(data)})
	}
}

func (s *Scanner) Detect(data []byte) (label, encoding string) {
	for _, p := range s.patterns {
		if bytes.Contains(data, p.data) {
			return p.label, p.encoding
		}
	}
	return "", ""
}

func (s *Scanner) Check(t testing.TB, surface string, data []byte) {
	t.Helper()
	if label, encoding := s.Detect(data); label != "" {
		t.Fatalf("canary detected: label=%s encoding=%s surface=%s", label, encoding, surface)
	}
}

// Tree fails on unreadable or unexpected files instead of silently skipping
// them. The caller supplies a dedicated test directory, not the system temp root.
// Returned relative names let tests require actual DB/WAL/log/snapshot coverage.
func (s *Scanner) Tree(t testing.TB, root string) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		s.Check(t, "filename", []byte(rel))
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular test artifact")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		defer clear(data)
		s.Check(t, rel, data)
		seen[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		t.Fatal("canary artifact scan failed")
	}
	return seen
}
