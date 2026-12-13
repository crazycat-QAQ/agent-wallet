package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"os"
	"reflect"
	"testing"
)

func TestAuthorizationGoldenIndependent(t *testing.T) {
	var vectors []struct{ Name, Body, Digest, Signed, Hash, Public string }
	raw, e := os.ReadFile("../../../../protocol/testdata/authorization-v1/vectors.json")
	if e != nil || json.Unmarshal(raw, &vectors) != nil || len(vectors) != 4 {
		t.Fatal(e)
	}
	c, e := NewAuthorizationCodec()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			body, _ := hex.DecodeString(v.Body)
			r, e := c.DecodeAuthorization(body)
			if e != nil {
				t.Fatal(e)
			}
			b, e := c.EncodeAuthorization(r)
			if e != nil || !bytes.Equal(b, body) {
				t.Fatal(e)
			}
			h, e := c.HashAuthorization(r)
			if e != nil || hex.EncodeToString(h[:]) != v.Digest {
				t.Fatal("digest", e)
			}
			signed, _ := hex.DecodeString(v.Signed)
			s, e := c.DecodeSignedAuthorization(signed)
			if e != nil {
				t.Fatal(e)
			}
			hash, e := c.HashSignedAuthorization(s)
			if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
				t.Fatal("signed hash", e)
			}
			pub, _ := hex.DecodeString(v.Public)
			if !ed25519.Verify(pub, h[:], s.Signature[:]) {
				t.Fatal("reference signature")
			}
			var d authorizationDTO
			if c.m.dec.Unmarshal(body, &d) != nil {
				t.Fatal("dto")
			}
			d.Version++
			bad, _ := c.m.enc.Marshal(d)
			if out, e := c.DecodeAuthorization(bad); e == nil || !reflect.DeepEqual(out, quota.AuthorizationReceipt{}) {
				t.Fatal("version accepted")
			}
			if _, e = c.DecodeAuthorization(append(body, 0)); e == nil {
				t.Fatal("trailing bytes")
			}
		})
	}
}
func FuzzAuthorizationCanonical(f *testing.F) {
	c, _ := NewAuthorizationCodec()
	var vectors []struct{ Signed string }
	raw, e := os.ReadFile("../../../../protocol/testdata/authorization-v1/vectors.json")
	if e != nil || json.Unmarshal(raw, &vectors) != nil {
		f.Fatal(e)
	}
	for _, v := range vectors {
		b, _ := hex.DecodeString(v.Signed)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, e := c.DecodeSignedAuthorization(raw)
		if e != nil {
			if !reflect.DeepEqual(r, quota.SignedAuthorization{}) {
				t.Fatal("stale result")
			}
			return
		}
		b, e := c.EncodeSignedAuthorization(r)
		if e != nil || !bytes.Equal(b, raw) {
			t.Fatal("noncanonical")
		}
	})
}
