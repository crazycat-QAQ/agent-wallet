package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestMPCDescriptorGolden(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/mpc-session-v1/descriptor.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct{ Wire, Hash string }
	if e = json.Unmarshal(raw, &f); e != nil {
		t.Fatal(e)
	}
	wire, e := hex.DecodeString(f.Wire)
	if e != nil {
		t.Fatal(e)
	}
	c, _ := NewMPCEnvelopeCodec()
	d, e := c.DecodeDescriptor(wire)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := c.HashDescriptor(d)
	if e != nil || hex.EncodeToString(hash[:]) != f.Hash {
		t.Fatal("digest", e)
	}
	encoded, e := c.EncodeDescriptor(d)
	if e != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("wire", e)
	}
	if _, e = c.DecodeDescriptor(append(encoded, 0)); e == nil {
		t.Fatal("trailing bytes accepted")
	}
}
