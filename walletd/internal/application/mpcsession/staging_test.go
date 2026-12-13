package mpcsession

import (
	"bytes"
	"strings"
	"testing"
)

func TestSessionIDRequiresFullFreshEntropy(t *testing.T) {
	for _, input := range [][]byte{nil, {1}, make([]byte, 32)} {
		if id, e := NewSessionID(bytes.NewReader(input)); id != "" || e == nil {
			t.Fatal("accepted short or empty entropy")
		}
	}
	if id, e := NewSessionID(bytes.NewReader(bytes.Repeat([]byte{0xab}, 32))); e != nil || id != strings.Repeat("ab", 32) {
		t.Fatal("unexpected session ID", e)
	}
}
