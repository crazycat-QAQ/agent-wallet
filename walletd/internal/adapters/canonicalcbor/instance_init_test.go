package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func TestInstanceInitIntentIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../protocol/testdata/v1/instance_init_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ InstanceID, OperationID, NodeRole, Environment, OwnerPublicKey, CBORHex, HashHex string }
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 4 {
		t.Fatal("incomplete vectors")
	}
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		public, e := hex.DecodeString(v.OwnerPublicKey)
		if e != nil {
			t.Fatal(e)
		}
		intent := identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: domaincore.InstanceID(v.InstanceID), NodeRole: domaincore.NodeRole(v.NodeRole), Environment: v.Environment}, OperationID: domaincore.OperationID(v.OperationID), OwnerPublicKey: identitymodel.IdentityPublicKey(public)}
		wire, e := c.EncodeInstanceInitIntent(intent)
		if e != nil || hex.EncodeToString(wire) != v.CBORHex {
			t.Fatal("CBOR differs from independent vector", e)
		}
		hash, e := c.HashInstanceInitIntent(intent)
		if e != nil || hex.EncodeToString(hash[:]) != v.HashHex {
			t.Fatal("Hash differs from independent vector", e)
		}
		for _, mutate := range []func(*identitymodel.InstanceInitIntent){func(x *identitymodel.InstanceInitIntent) { x.InstanceID = "other" }, func(x *identitymodel.InstanceInitIntent) { x.OperationID = "other" }, func(x *identitymodel.InstanceInitIntent) { x.Environment = "other" }, func(x *identitymodel.InstanceInitIntent) { x.OwnerPublicKey[0] ^= 1 }, func(x *identitymodel.InstanceInitIntent) {
			if x.NodeRole == domaincore.RoleLocal {
				x.NodeRole = domaincore.RolePolicy
			} else {
				x.NodeRole = domaincore.RoleLocal
			}
		}} {
			changed := intent
			mutate(&changed)
			got, e := c.HashInstanceInitIntent(changed)
			if e != nil || got == hash {
				t.Fatal("unbound intent field", e)
			}
		}
		wire[0] ^= 1
		fresh, e := c.EncodeInstanceInitIntent(intent)
		if e != nil || bytes.Equal(wire, fresh) {
			t.Fatal("shared buffer")
		}
	}
	for _, c := range []*Codec{nil, {}, c} {
		wire, err := c.EncodeInstanceInitIntent(identitymodel.InstanceInitIntent{})
		if err == nil || wire != nil {
			t.Fatal("invalid intent encoded")
		}
		hash, err := c.HashInstanceInitIntent(identitymodel.InstanceInitIntent{})
		if err == nil || hash != (identitymodel.MessageDigest{}) {
			t.Fatal("invalid intent hashed")
		}
	}
}
