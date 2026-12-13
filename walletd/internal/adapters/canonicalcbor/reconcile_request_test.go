package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"os"
	"testing"
)

func reconcileFixture() evm.ReconcileBody {
	b := evm.ReconcileBody{Ref: job.JobRef{Environment: "test", Wallet: core.WalletRef{InstanceID: "instance-one", WalletID: "wallet-one"}, RequestID: "tx-one"}, OperationID: "reconcile-one"}
	for i := range b.PlanHash {
		b.PlanHash[i] = 2
	}
	return b
}
func TestReconcileRequestMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/reconcile-request-v1/request.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		CBOR string `json:"cbor"`
		Hash string `json:"hash"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	c, _ := NewReconcileRequestCodec()
	b := reconcileFixture()
	out, e := c.EncodeReconcile(b)
	if e != nil || hex.EncodeToString(out) != v.CBOR {
		t.Fatal("bytes", e)
	}
	hash, e := c.HashReconcile(b)
	if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
		t.Fatal("hash", e)
	}
	if got, e := c.DecodeReconcile(out); e != nil || got != b {
		t.Fatal("roundtrip", e)
	}
	if _, e = c.DecodeReconcile(append(bytes.Clone(out), 0)); e == nil {
		t.Fatal("trailer")
	}
	read, _ := NewPayloadReadCodec()
	if _, e = read.DecodePayloadRead(out); e == nil {
		t.Fatal("domain alias")
	}
}
func FuzzReconcileRequestCanonical(f *testing.F) {
	c, _ := NewReconcileRequestCodec()
	raw, _ := c.EncodeReconcile(reconcileFixture())
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeReconcile(raw)
		if e != nil {
			return
		}
		encoded, e := c.EncodeReconcile(b)
		if e != nil || !bytes.Equal(raw, encoded) {
			t.Fatal("noncanonical")
		}
	})
}
