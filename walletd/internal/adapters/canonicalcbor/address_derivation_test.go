package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os"
	"testing"
)

func TestAddressDeriveMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/address-derive-v1/derive.json")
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
	c, _ := NewAddressDerivationCodec()
	b := address.DeriveBody{Environment: "test", Wallet: core.WalletRef{InstanceID: "instance-one", WalletID: "wallet-one"}, Selection: chain.Selection{Chain: chain.Ref{Namespace: "eip155", Reference: "1"}, Profile: chain.ProfileRef{ID: "evm/eip1559", RulesVersion: 1}}, OperationID: "derive-one"}
	out, e := c.EncodeDerivation(b)
	if e != nil || hex.EncodeToString(out) != v.CBOR {
		t.Fatal("bytes", e)
	}
	hash, e := c.HashDerivation(b)
	if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
		t.Fatal("hash", e)
	}
	got, e := c.DecodeDerivation(out)
	if e != nil || got != b {
		t.Fatal("roundtrip", e)
	}
	for _, bad := range [][]byte{append(bytes.Clone(out), 0), out[:len(out)-1]} {
		if _, e = c.DecodeDerivation(bad); e == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
}
func FuzzAddressDerivationCanonical(f *testing.F) {
	c, _ := NewAddressDerivationCodec()
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeDerivation(raw)
		if e != nil {
			return
		}
		out, e := c.EncodeDerivation(b)
		if e != nil || !bytes.Equal(out, raw) {
			t.Fatal("noncanonical")
		}
	})
}
