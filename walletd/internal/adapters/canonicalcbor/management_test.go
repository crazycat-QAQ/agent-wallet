package canonicalcbor

import (
	"encoding/hex"
	"encoding/json"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"os"
	"testing"
)

func TestManagementMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/local-management-v1/create.json")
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
	c, _ := NewManagementCodec()
	b := model.Body{Action: identity.ActionWalletCreate, Environment: "test", Instance: "instance-one", Operation: "owner-create", Creation: "creation-one", InputID: "input-00000000000000000000000001"}
	out, e := c.EncodeManagement(b)
	if e != nil || hex.EncodeToString(out) != v.CBOR {
		t.Fatal("canonical mismatch", e)
	}
	h, e := c.HashManagement(b)
	if e != nil || hex.EncodeToString(h[:]) != v.Hash {
		t.Fatal("hash mismatch", e)
	}
	round, e := c.DecodeManagement(out)
	if e != nil || round != b {
		t.Fatal("round trip", e)
	}
	for _, bad := range [][]byte{append(append([]byte{}, out...), 0), out[:len(out)-1], append([]byte{0xb8, 17}, out[1:]...)} {
		if _, e = c.DecodeManagement(bad); e == nil {
			t.Fatal("noncanonical accepted")
		}
	}
	b.InputID = "password-hash"
	if _, e = c.EncodeManagement(b); e == nil {
		t.Fatal("short opaque input accepted")
	}
}
func FuzzManagementCanonical(f *testing.F) {
	c, _ := NewManagementCodec()
	b := model.Body{Action: identity.ActionWalletCreate, Environment: "test", Instance: "instance-one", Operation: "owner-create", Creation: "creation-one", InputID: "input-00000000000000000000000001"}
	raw, _ := c.EncodeManagement(b)
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeManagement(raw)
		if e != nil {
			return
		}
		encoded, e := c.EncodeManagement(b)
		if e != nil || string(encoded) != string(raw) {
			t.Fatal("noncanonical accepted")
		}
	})
}

func TestManagementListMatchIndependentVector(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/local-management-v1/list.json")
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
	c, _ := NewManagementCodec()
	b := model.Body{Action: model.AdminList, Environment: "test", Instance: "instance-one", Operation: "owner-list", AfterID: "wallet-before", Limit: 2}
	encoded, e := c.EncodeManagement(b)
	if e != nil || hex.EncodeToString(encoded) != v.CBOR {
		t.Fatal("list bytes", e)
	}
	hash, e := c.HashManagement(b)
	if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
		t.Fatal("list hash", e)
	}
	if got, e := c.DecodeManagement(encoded); e != nil || got != b {
		t.Fatal("list roundtrip", e)
	}
	b.AfterID = "wallet-after"
	changed, e := c.HashManagement(b)
	if e != nil || changed == hash {
		t.Fatal("cursor not signed", e)
	}
}
