package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPeeringSharedIndependentGoldenVectors(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("..", "..", "..", "..", "protocol", "testdata", "peer-control-v1", "vectors.json"))
	if e != nil {
		t.Fatal(e)
	}
	// The artifact uses snake_case so the fixed fields are explicitly named.
	var artifact struct {
		Vectors []struct {
			Name    string `json:"name"`
			Kind    string `json:"kind"`
			WireHex string `json:"wire_hex"`
			HashHex string `json:"hash_hex"`
		} `json:"vectors"`
	}
	if e = json.Unmarshal(raw, &artifact); e != nil {
		t.Fatal(e)
	}
	codec, _ := NewPeeringCodec()
	for _, v := range artifact.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			wire, e := hex.DecodeString(v.WireHex)
			if e != nil {
				t.Fatal(e)
			}
			var again []byte
			var digest [32]byte
			switch v.Kind {
			case "command":
				b, x := codec.DecodePeerCommand(wire)
				if x != nil {
					t.Fatal(x)
				}
				again, e = codec.EncodePeerCommand(b)
				h, x := codec.HashPeerCommand(b)
				if x != nil {
					t.Fatal(x)
				}
				digest = [32]byte(h)
				if b.Environment != "test" || b.Instance != "local-a" || b.PairingID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
					t.Fatal("wrong field mapping")
				}
			case "record":
				b, x := codec.DecodePeerRecord(wire)
				if x != nil {
					t.Fatal(x)
				}
				again, e = codec.EncodePeerRecord(b)
				h, x := codec.HashPeerRecord(b)
				if x != nil {
					t.Fatal(x)
				}
				digest = [32]byte(h)
				if b.Environment != "test" || b.Instance != "local-a" || b.Kind != "INSTANCE_BINDING" {
					t.Fatal("wrong field mapping")
				}
			case "certificate":
				b, x := codec.DecodeCertificateStatement(wire)
				if x != nil {
					t.Fatal(x)
				}
				again, e = codec.EncodeCertificateStatement(b)
				h, x := codec.HashCertificateStatement(b)
				if x != nil {
					t.Fatal(x)
				}
				digest = [32]byte(h)
				if b.Issuer != "local-a" || b.Devices.Policy.Instance != "policy-b" || b.NotAfter-b.NotBefore != 24*60*60*1000 {
					t.Fatal("wrong field mapping")
				}
			default:
				t.Fatal("unknown reference kind")
			}
			if e != nil || !bytes.Equal(wire, again) || hex.EncodeToString(digest[:]) != v.HashHex {
				t.Fatal("independent reference mismatch")
			}
		})
	}
	if len(artifact.Vectors) != 5 {
		t.Fatal("frozen reference set changed")
	}
}
