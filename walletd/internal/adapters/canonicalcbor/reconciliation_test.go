package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	"os"
	"reflect"
	"testing"
)

type finalityVector struct{ Kind, Body, Hash string }

func finalityVectors(t testing.TB) []finalityVector {
	t.Helper()
	var v []finalityVector
	b, e := os.ReadFile("../../../../protocol/testdata/nonce-finality-v1/vectors.json")
	if e != nil || json.Unmarshal(b, &v) != nil || len(v) != 3 {
		t.Fatal(e)
	}
	return v
}
func TestNonceFinalityGoldenIndependent(t *testing.T) {
	c, _ := NewReconciliationCodec()
	for _, v := range finalityVectors(t) {
		raw, _ := hex.DecodeString(v.Body)
		var b []byte
		var hash [32]byte
		var e error
		if v.Kind == "finality" {
			r, x := c.DecodeFinality(raw)
			if x != nil {
				t.Fatal(x)
			}
			b, e = c.EncodeFinality(r)
			hash, _ = c.HashFinality(r)
		} else {
			r, x := c.DecodeObservation(raw)
			if x != nil {
				t.Fatal(x)
			}
			b, e = c.EncodeObservation(r)
			hash, _ = c.HashObservation(r)
		}
		if e != nil || !bytes.Equal(b, raw) || hex.EncodeToString(hash[:]) != v.Hash {
			t.Fatal("independent finality", e)
		}
	}
}
func FuzzNonceFinalityCanonical(f *testing.F) {
	c, _ := NewReconciliationCodec()
	for _, v := range finalityVectors(f) {
		b, _ := hex.DecodeString(v.Body)
		f.Add(v.Kind, b)
	}
	f.Fuzz(func(t *testing.T, kind string, raw []byte) {
		if kind == "finality" {
			r, e := c.DecodeFinality(raw)
			if e != nil {
				if !reflect.DeepEqual(r, model.Finality{}) {
					t.Fatal("stale finality")
				}
				return
			}
			b, e := c.EncodeFinality(r)
			if e != nil || !bytes.Equal(b, raw) {
				t.Fatal("noncanonical finality")
			}
		} else {
			r, e := c.DecodeObservation(raw)
			if e != nil {
				if !reflect.DeepEqual(r, model.Observation{}) {
					t.Fatal("stale observation")
				}
				return
			}
			b, e := c.EncodeObservation(r)
			if e != nil || !bytes.Equal(b, raw) {
				t.Fatal("noncanonical observation")
			}
		}
	})
}
