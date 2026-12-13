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

func payloadReadFixture() evm.PayloadReadBody {
	b := evm.PayloadReadBody{Ref: job.JobRef{Environment: "test", Wallet: core.WalletRef{InstanceID: "instance-one", WalletID: "wallet-one"}, RequestID: "tx-one"}, OperationID: "read-one"}
	for i := range b.PlanHash {
		b.PlanHash[i] = 1
	}
	return b
}
func TestPayloadReadMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/signed-payload-read-v1/read.json")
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
	c, _ := NewPayloadReadCodec()
	b := payloadReadFixture()
	out, e := c.EncodePayloadRead(b)
	if e != nil || hex.EncodeToString(out) != v.CBOR {
		t.Fatal("bytes", e)
	}
	h, e := c.HashPayloadRead(b)
	if e != nil || hex.EncodeToString(h[:]) != v.Hash {
		t.Fatal("hash", e)
	}
	got, e := c.DecodePayloadRead(out)
	if e != nil || got != b {
		t.Fatal("roundtrip", e)
	}
	for _, bad := range [][]byte{append(bytes.Clone(out), 0), out[:len(out)-1]} {
		if _, e = c.DecodePayloadRead(bad); e == nil {
			t.Fatal("invalid bytes accepted")
		}
	}
}
func FuzzPayloadReadCanonical(f *testing.F) {
	c, _ := NewPayloadReadCodec()
	raw, _ := c.EncodePayloadRead(payloadReadFixture())
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodePayloadRead(raw)
		if e != nil {
			return
		}
		out, e := c.EncodePayloadRead(b)
		if e != nil || !bytes.Equal(out, raw) {
			t.Fatal("noncanonical")
		}
	})
}
