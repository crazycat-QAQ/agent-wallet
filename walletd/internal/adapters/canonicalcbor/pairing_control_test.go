package canonicalcbor

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func pairingControlVectors(t testing.TB) []pairingVector {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "..", "..", "protocol", "testdata", "pairing-control-v1", "vectors.json"))
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Vectors []pairingVector `json:"vectors"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Vectors) != 3 {
		t.Fatal("missing control vectors")
	}
	return v.Vectors
}
func TestPairingControlIndependentVectors(t *testing.T) {
	c, _ := NewPairingCodec()
	for _, v := range pairingControlVectors(t) {
		switch v.Name {
		case "draft":
			checkPairingVector(t, c, v, c.DecodePairingDraft, c.EncodePairingDraft, c.HashPairingDraft)
		case "read":
			checkPairingVector(t, c, v, c.DecodePairingRead, c.EncodePairingRead, c.HashPairingRead)
		case "checkpoint":
			checkPairingVector(t, c, v, c.DecodePairingCheckpoint, c.EncodePairingCheckpoint, c.HashPairingCheckpoint)
		default:
			t.Fatal(v.Name)
		}
	}
}
func FuzzPairingControlCanonical(f *testing.F) {
	c, _ := NewPairingCodec()
	for _, v := range pairingControlVectors(f) {
		raw, e := hex.DecodeString(v.Wire)
		if e != nil {
			f.Fatal(e)
		}
		f.Add(raw)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		pairingFuzzRoundTrip(t, raw, c.DecodePairingDraft, c.EncodePairingDraft, c.HashPairingDraft)
		pairingFuzzRoundTrip(t, raw, c.DecodePairingRead, c.EncodePairingRead, c.HashPairingRead)
		pairingFuzzRoundTrip(t, raw, c.DecodePairingCheckpoint, c.EncodePairingCheckpoint, c.HashPairingCheckpoint)
	})
}
