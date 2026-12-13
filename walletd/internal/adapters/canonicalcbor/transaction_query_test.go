package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func queryFixture() evm.QueryBody {
	return evm.QueryBody{Action: identity.ActionTransactionWait, Environment: "test", Wallet: core.WalletRef{InstanceID: "instance-one", WalletID: "wallet-one"}, RequestID: "tx-one", OperationID: "wait-one", After: 7, TimeoutSeconds: 2}
}
func TestTransactionQueryMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/transaction-query-v1/wait.json")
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
	c, _ := NewQueryCodec()
	b := queryFixture()
	out, e := c.EncodeQuery(b)
	if e != nil || hex.EncodeToString(out) != v.CBOR {
		t.Fatal("bytes", e)
	}
	hash, e := c.HashQuery(b)
	if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
		t.Fatal("hash", e)
	}
	if got, e := c.DecodeQuery(out); e != nil || got != b {
		t.Fatal("roundtrip", e)
	}
	b.TimeoutSeconds = 21
	if _, e = c.EncodeQuery(b); e == nil {
		t.Fatal("unbounded wait")
	}
	if _, e = c.DecodeQuery(append(bytes.Clone(out), 0)); e == nil {
		t.Fatal("trailer")
	}
}
func FuzzTransactionQueryCanonical(f *testing.F) {
	c, _ := NewQueryCodec()
	raw, _ := c.EncodeQuery(queryFixture())
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeQuery(raw)
		if e != nil {
			return
		}
		encoded, e := c.EncodeQuery(b)
		if e != nil || !bytes.Equal(encoded, raw) {
			t.Fatal("noncanonical")
		}
	})
}

func TestOwnerGrantQueryCommitsBothSelectors(t *testing.T) {
	c, _ := NewQueryCodec()
	b := evm.QueryBody{Action: identity.ActionOwnerTransactionRead, Environment: "test", Wallet: core.WalletRef{InstanceID: "A", WalletID: "W1"}, RequestID: "R9", OperationID: "Q9", GrantID: "G1", GrantHash: [32]byte{1}}
	raw, e := c.EncodeQuery(b)
	if e != nil {
		t.Fatal(e)
	}
	got, e := c.DecodeQuery(raw)
	if e != nil || got != b {
		t.Fatal("grant lookup roundtrip", e)
	}
	digest, _ := c.HashQuery(b)
	for _, change := range []func(*evm.QueryBody){func(v *evm.QueryBody) { v.GrantID = "G2" }, func(v *evm.QueryBody) { v.GrantHash[0]++ }, func(v *evm.QueryBody) { v.RequestID = "R8" }, func(v *evm.QueryBody) { v.Wallet.WalletID = "W2" }} {
		changed := b
		change(&changed)
		h, e := c.HashQuery(changed)
		if e != nil || h == digest {
			t.Fatal("unbound selector", e)
		}
	}
	for _, change := range []func(*evm.QueryBody){func(v *evm.QueryBody) { v.GrantID = "" }, func(v *evm.QueryBody) { v.GrantHash = [32]byte{} }, func(v *evm.QueryBody) { v.Action = identity.ActionTransactionRead }} {
		changed := b
		change(&changed)
		if _, e := c.EncodeQuery(changed); e == nil {
			t.Fatal("accepted incomplete or Agent lookup")
		}
	}
}
