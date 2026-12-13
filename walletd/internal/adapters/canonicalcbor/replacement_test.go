package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"os"
	"reflect"
	"testing"
)

type replacementVector struct{ Type, Body, Hash, Signed, SignedHash, Public string }

func replacementVectors(t testing.TB) []replacementVector {
	t.Helper()
	var v []replacementVector
	b, e := os.ReadFile("../../../../protocol/testdata/replacement-v1/vectors.json")
	if e != nil || json.Unmarshal(b, &v) != nil || len(v) != 8 {
		t.Fatal(e)
	}
	return v
}
func TestReplacementGoldenIndependent(t *testing.T) {
	c, _ := NewReplacementCodec()
	for _, v := range replacementVectors(t) {
		raw, _ := hex.DecodeString(v.Body)
		switch v.Type {
		case "grant":
			r, e := c.DecodeGrant(raw)
			if e != nil {
				t.Fatal(e)
			}
			b, e := c.EncodeGrant(r)
			if e != nil || !bytes.Equal(raw, b) {
				t.Fatal(e)
			}
			h, e := c.HashGrant(r)
			if e != nil || hex.EncodeToString(h[:]) != v.Hash {
				t.Fatal("grant hash", e)
			}
		case "prepare":
			r, e := c.DecodeReplacement(raw)
			if e != nil {
				t.Fatal(e)
			}
			h, e := c.HashReplacement(r)
			if e != nil || hex.EncodeToString(h[:]) != v.Hash {
				t.Fatal("prepare hash", e)
			}
		case "certificate":
			wire, _ := hex.DecodeString(v.Signed)
			r, e := c.DecodeCertificate(wire)
			if e != nil {
				t.Fatal(e)
			}
			b, e := c.EncodeCertificateBody(r.Body)
			if e != nil || !bytes.Equal(raw, b) {
				t.Fatal(e)
			}
			h, e := c.HashCertificate(r)
			if e != nil || hex.EncodeToString(h[:]) != v.SignedHash {
				t.Fatal("certificate hash", e)
			}
			jc, _ := NewCriticalCodec()
			digest, e := jc.HashCritical(r.Device.Record)
			if e != nil {
				t.Fatal(e)
			}
			pub, _ := hex.DecodeString(v.Public)
			if !ed25519.Verify(pub, digest[:], r.Device.Signature[:]) {
				t.Fatal("Device signature")
			}
		}
	}
}
func FuzzReplacementCanonical(f *testing.F) {
	c, _ := NewReplacementCodec()
	for _, v := range replacementVectors(f) {
		raw, _ := hex.DecodeString(v.Body)
		kind := v.Type
		if kind == "certificate" {
			raw, _ = hex.DecodeString(v.Signed)
		}
		f.Add(kind, raw)
	}
	f.Fuzz(func(t *testing.T, kind string, raw []byte) {
		switch kind {
		case "grant":
			r, e := c.DecodeGrant(raw)
			if e != nil {
				if !reflect.DeepEqual(r, model.Grant{}) {
					t.Fatal("stale grant")
				}
				return
			}
			b, e := c.EncodeGrant(r)
			if e != nil || !bytes.Equal(raw, b) {
				t.Fatal("grant canonical")
			}
		case "prepare":
			r, e := c.DecodeReplacement(raw)
			if e != nil {
				if !reflect.DeepEqual(r, model.PrepareBody{}) {
					t.Fatal("stale prepare")
				}
				return
			}
			b, e := c.EncodeReplacement(r)
			if e != nil || !bytes.Equal(raw, b) {
				t.Fatal("prepare canonical")
			}
		case "certificate":
			r, e := c.DecodeCertificate(raw)
			if e != nil {
				if !reflect.DeepEqual(r, model.Certificate{}) {
					t.Fatal("stale certificate")
				}
				return
			}
			b, e := c.EncodeCertificate(r)
			if e != nil || !bytes.Equal(raw, b) {
				t.Fatal("certificate canonical")
			}
		}
	})
}
