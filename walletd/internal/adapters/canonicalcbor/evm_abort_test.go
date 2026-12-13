package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"os"
	"testing"
)

func TestEVMAbortIndependentVectors(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/transaction-abort-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vectors []struct {
		Name, Environment, Instance, Wallet, Request, Reason, Cbor, Hash string
		PlanHash                                                         string `json:"plan_hash"`
		Generation                                                       uint64
		JobVersion                                                       uint64 `json:"job_version"`
	}
	if e = json.Unmarshal(raw, &vectors); e != nil {
		t.Fatal(e)
	}
	c, e := NewEVMAbortCodec()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			p, _ := hex.DecodeString(v.PlanHash)
			b := evm.AbortBody{Ref: model.JobRef{Environment: v.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(v.Instance), WalletID: core.WalletID(v.Wallet)}, RequestID: v.Request}, Generation: core.StateVersion(v.Generation), JobVersion: core.StateVersion(v.JobVersion), Reason: evm.AbortReason(v.Reason)}
			copy(b.PlanHash[:], p)
			encoded, e := c.EncodeAbort(b)
			if e != nil || hex.EncodeToString(encoded) != v.Cbor {
				t.Fatal("independent bytes mismatch", e)
			}
			h, e := c.HashAbort(b)
			if e != nil || hex.EncodeToString(h[:]) != v.Hash {
				t.Fatal("independent hash mismatch", e)
			}
			decoded, e := c.DecodeAbort(encoded)
			if e != nil || decoded != b {
				t.Fatal("decode", e)
			}
			mutations := []func(*evm.AbortBody){func(v *evm.AbortBody) { v.Ref.Environment += "x" }, func(v *evm.AbortBody) { v.Ref.Wallet.InstanceID += "x" }, func(v *evm.AbortBody) { v.Ref.Wallet.WalletID += "x" }, func(v *evm.AbortBody) { v.Ref.RequestID += "x" }, func(v *evm.AbortBody) { v.PlanHash[0] ^= 1 }, func(v *evm.AbortBody) {
				if v.Generation == 1 {
					v.Generation++
				} else {
					v.Generation--
				}
			}, func(v *evm.AbortBody) {
				if v.JobVersion == 2 {
					v.JobVersion++
				} else {
					v.JobVersion--
				}
			}, func(v *evm.AbortBody) {
				if v.Reason == evm.AbortCancel {
					v.Reason = evm.AbortExpire
				} else {
					v.Reason = evm.AbortCancel
				}
			}}
			for _, mutate := range mutations {
				other := b
				mutate(&other)
				changed, e := c.HashAbort(other)
				if e != nil || changed == h {
					t.Fatal("field not committed", e)
				}
			}
			for _, bad := range [][]byte{append(append([]byte{}, encoded...), 0), append([]byte{0xb8, 9}, encoded[1:]...), encoded[:len(encoded)-1]} {
				if _, e = c.DecodeAbort(bad); e == nil {
					t.Fatal("noncanonical accepted")
				}
			}
		})
	}
}
func FuzzEVMAbortCanonical(f *testing.F) {
	c, e := NewEVMAbortCodec()
	if e != nil {
		f.Fatal(e)
	}
	b := evm.AbortBody{Ref: model.JobRef{Environment: "test", Wallet: core.WalletRef{InstanceID: "instance", WalletID: "wallet"}, RequestID: "request"}, Generation: 1, JobVersion: 2, Reason: evm.AbortCancel}
	b.PlanHash[0] = 1
	raw, e := c.EncodeAbort(b)
	if e != nil {
		f.Fatal(e)
	}
	f.Add(raw)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeAbort(raw)
		if e != nil {
			return
		}
		encoded, e := c.EncodeAbort(b)
		if e != nil || !bytes.Equal(raw, encoded) {
			t.Fatal("noncanonical roundtrip")
		}
	})
}
