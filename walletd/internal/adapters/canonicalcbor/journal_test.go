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

func criticalVectors(t testing.TB) (*CriticalCodec, [][]byte) {
	t.Helper()
	raw, e := os.ReadFile("../../../../protocol/testdata/critical-journal-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vs []struct{ Body, Digest, Signed, Hash, Public string }
	if e = json.Unmarshal(raw, &vs); e != nil {
		t.Fatal(e)
	}
	c, e := NewCriticalCodec()
	if e != nil {
		t.Fatal(e)
	}
	sig, e := crypt.NewCriticalSignatures(c)
	if e != nil {
		t.Fatal(e)
	}
	var inputs [][]byte
	for _, v := range vs {
		b, _ := hex.DecodeString(v.Signed)
		record, e := c.DecodeSignedCritical(b)
		if e != nil {
			t.Fatal(e)
		}
		encoded, e := c.EncodeSignedCritical(record)
		if e != nil || !bytes.Equal(encoded, b) {
			t.Fatal("independent signed critical encoding")
		}
		body, e := c.EncodeCritical(record.Record)
		if e != nil || hex.EncodeToString(body) != v.Body {
			t.Fatal("independent critical body")
		}
		h, e := c.HashCritical(record.Record)
		if e != nil || hex.EncodeToString(h[:]) != v.Digest {
			t.Fatal("independent critical digest")
		}
		full, e := c.HashSignedCritical(record)
		if e != nil || hex.EncodeToString(full[:]) != v.Hash {
			t.Fatal("independent critical hash")
		}
		pub, _ := hex.DecodeString(v.Public)
		if e = sig.VerifyCritical(context.Background(), identity.IdentityPublicKey(pub), record); e != nil {
			t.Fatal(e)
		}
		inputs = append(inputs, b)
	}
	return c, inputs
}
func TestCriticalIndependentVectorsAndDomainSeparation(t *testing.T) {
	c, vs := criticalVectors(t)
	a, _ := NewAuditCodec()
	for _, raw := range vs {
		if _, e := a.DecodeSignedAudit(raw); e == nil {
			t.Fatal("critical record accepted as audit")
		}
		for _, bad := range [][]byte{raw[:len(raw)-1], append(append([]byte{}, raw...), 0), append([]byte{0xb8, 2}, raw[1:]...)} {
			if _, e := c.DecodeSignedCritical(bad); e == nil {
				t.Fatal("noncanonical critical record accepted")
			}
		}
	}
}
func FuzzCriticalCanonical(f *testing.F) {
	c, vs := criticalVectors(f)
	for _, v := range vs {
		f.Add(v)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		v, e := c.DecodeSignedCritical(b)
		if e != nil {
			return
		}
		out, e := c.EncodeSignedCritical(v)
		if e != nil || !bytes.Equal(out, b) {
			t.Fatal("critical canonical changed")
		}
	})
}
