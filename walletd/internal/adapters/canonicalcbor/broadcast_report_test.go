package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"os"
	"reflect"
	"testing"
)

type broadcastVector struct{ Body, Hash string }

func broadcastVectors(t testing.TB) []broadcastVector {
	t.Helper()
	var v []broadcastVector
	b, e := os.ReadFile("../../../../protocol/testdata/broadcast-report-v1/vectors.json")
	if e != nil || json.Unmarshal(b, &v) != nil || len(v) != 3 {
		t.Fatal(e)
	}
	return v
}
func TestBroadcastGoldenIndependent(t *testing.T) {
	c, _ := NewBroadcastReportCodec()
	for _, v := range broadcastVectors(t) {
		raw, _ := hex.DecodeString(v.Body)
		b, e := c.DecodeBroadcastReport(raw)
		if e != nil {
			t.Fatal(e)
		}
		h, e := c.HashBroadcastReport(b)
		if e != nil || hex.EncodeToString(h[:]) != v.Hash {
			t.Fatal("hash", e)
		}
		round, e := c.EncodeBroadcastReport(b)
		if e != nil || !bytes.Equal(raw, round) {
			t.Fatal("round trip", e)
		}
		if _, e = c.DecodeBroadcastReport(append(raw, 0)); e == nil {
			t.Fatal("trailing data")
		}
	}
}
func FuzzBroadcastCanonical(f *testing.F) {
	c, _ := NewBroadcastReportCodec()
	for _, v := range broadcastVectors(f) {
		b, _ := hex.DecodeString(v.Body)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, e := c.DecodeBroadcastReport(raw)
		if e != nil {
			if !reflect.DeepEqual(r, evm.BroadcastReport{}) {
				t.Fatal("stale report")
			}
			return
		}
		b, e := c.EncodeBroadcastReport(r)
		if e != nil || !bytes.Equal(raw, b) {
			t.Fatal("noncanonical report")
		}
	})
}
