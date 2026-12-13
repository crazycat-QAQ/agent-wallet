package identity

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

func TestSharedSignatureAndPublicKeyRejections(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/v1/rejection_vectors_v1.json")
	if e != nil {
		t.Fatal(e)
	}
	var catalog struct {
		FormatVersion string
		Vectors       []struct{ Name, Kind, Stage, PublicKeyHex, SignedCBORHex string }
	}
	if e = json.Unmarshal(raw, &catalog); e != nil {
		t.Fatal(e)
	}
	if catalog.FormatVersion != "1" || len(catalog.Vectors) != 104 {
		t.Fatal("rejection contract changed")
	}
	a, c := fixture(t)
	ctx := context.Background()
	count := 0
	for _, v := range catalog.Vectors {
		if v.Stage == "decode" {
			continue
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			public, e := a.ParsePublicKey(decodeHex(t, v.PublicKeyHex))
			if v.Stage == "key" {
				if e == nil {
					t.Fatal("invalid public key accepted")
				}
				return
			}
			if v.Stage != "verify" || e != nil {
				t.Fatal("invalid verification fixture", e)
			}
			value := decodeMessage(t, c, messageVector{Kind: v.Kind, SignedCBORHex: v.SignedCBORHex})
			if e = verify(a, ctx, public, value); e == nil {
				t.Fatal("forged or tampered proof accepted")
			}
		})
	}
	if count != 20 {
		t.Fatal("missing cryptographic rejection cases")
	}
}
