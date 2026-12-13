package canonicalcbor

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func auditVectors(t testing.TB) (*AuditCodec, [][]byte) {
	t.Helper()
	raw, e := os.ReadFile("../../../../protocol/testdata/audit-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vs []struct{ Body, Digest, Signed, Hash, Public string }
	if e = json.Unmarshal(raw, &vs); e != nil {
		t.Fatal(e)
	}
	c, e := NewAuditCodec()
	if e != nil {
		t.Fatal(e)
	}
	sig, e := crypt.NewAuditSignatures(c)
	if e != nil {
		t.Fatal(e)
	}
	var inputs [][]byte
	for _, v := range vs {
		b, _ := hex.DecodeString(v.Signed)
		event, e := c.DecodeSignedAudit(b)
		if e != nil {
			t.Fatal(e)
		}
		encoded, e := c.EncodeSignedAudit(event)
		if e != nil || !bytes.Equal(encoded, b) {
			t.Fatal("independent signed encoding")
		}
		body, e := c.EncodeAudit(event.Event)
		if e != nil || hex.EncodeToString(body) != v.Body {
			t.Fatal("independent event encoding")
		}
		h, e := c.HashAudit(event.Event)
		if e != nil || hex.EncodeToString(h[:]) != v.Digest {
			t.Fatal("independent digest")
		}
		full, e := c.HashSignedAudit(event)
		if e != nil || hex.EncodeToString(full[:]) != v.Hash {
			t.Fatal("independent event hash")
		}
		pub, _ := hex.DecodeString(v.Public)
		if e = sig.VerifyAudit(context.Background(), identity.IdentityPublicKey(pub), event); e != nil {
			t.Fatal(e)
		}
		inputs = append(inputs, b)
	}
	return c, inputs
}
func TestAuditIndependentVectors(t *testing.T) {
	c, vs := auditVectors(t)
	for _, raw := range vs {
		for _, bad := range [][]byte{raw[:len(raw)-1], append(append([]byte{}, raw...), 0), append([]byte{0xb8, 2}, raw[1:]...)} {
			if _, e := c.DecodeSignedAudit(bad); e == nil {
				t.Fatal("noncanonical audit accepted")
			}
		}
	}
}
func FuzzAuditCanonical(f *testing.F) {
	c, vs := auditVectors(f)
	for _, v := range vs {
		f.Add(v)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		v, e := c.DecodeSignedAudit(b)
		if e != nil {
			return
		}
		out, e := c.EncodeSignedAudit(v)
		if e != nil || !bytes.Equal(out, b) {
			t.Fatal("canonical audit changed")
		}
	})
}
