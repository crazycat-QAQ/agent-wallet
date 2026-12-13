package canonicalcbor

import (
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func TestCredentialRotationCanonicalVectors(t *testing.T) {
	oldRaw, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	newRaw, _ := hex.DecodeString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
	old, newKey := identitymodel.IdentityPublicKey(oldRaw), identitymodel.IdentityPublicKey(newRaw)
	c, e := New()
	if e != nil {
		t.Fatal(e)
	}
	owner := identitymodel.OwnerRotationBody{InstanceID: "instance-1", OperationID: "rotate-1", ExpectedCredentialVersion: 2, ExpectedRecordVersion: 3, PublicKey: newKey}
	agent := identitymodel.AgentRotationBody{Wallet: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "a"}, OperationID: "rotate-1", AgentID: "agent-a", ExpectedCredentialVersion: 2, ExpectedRecordVersion: 3, ExpectedBindingVersion: 5, PublicKey: newKey, Scopes: []string{"transaction.prepare", "wallet.read"}}
	device := identitymodel.DeviceRotationBody{InstanceID: "instance-1", OperationID: "rotate-1", DeviceID: "device-a", ExpectedCredentialVersion: 2, ExpectedRecordVersion: 3}
	var command, body identitymodel.MessageDigest
	for i := range command {
		command[i] = 0x33
		body[i] = 0x44
	}
	statement := identitymodel.DeviceRotationStatement{Body: device, PreviousPublicKey: old, PublicKey: newKey, OwnerCommandHash: command}
	resolution := identitymodel.RotationResolutionBody{InstanceID: "instance-1", OperationID: "resolve-1", Target: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1", WalletID: "a"}, OperationID: "rotate-1"}, Kind: identitymodel.PrincipalAgent, BodyHash: body}
	var catalog struct {
		Version int
		Vectors []struct{ Name, Domain, CBORHex, HashHex string }
	}
	raw, e := os.ReadFile("../../../../protocol/testdata/v1/credential_rotation_v1.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, &catalog); e != nil {
		t.Fatal(e)
	}
	if catalog.Version != 1 || len(catalog.Vectors) != 5 {
		t.Fatal("incomplete rotation vectors")
	}
	for _, v := range catalog.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var wire []byte
			var hash identitymodel.MessageDigest
			var err error
			switch v.Name {
			case "owner":
				wire, err = c.EncodeOwnerRotationBody(owner)
				hash, e = c.HashOwnerRotationBody(owner)
			case "agent":
				wire, err = c.EncodeAgentRotationBody(agent)
				hash, e = c.HashAgentRotationBody(agent)
			case "device":
				wire, err = c.EncodeDeviceRotationBody(device)
				hash, e = c.HashDeviceRotationBody(device)
			case "statement":
				wire, err = c.EncodeDeviceRotationStatement(statement)
				hash, e = c.HashDeviceRotationStatement(statement)
			case "resolution":
				wire, err = c.EncodeRotationResolutionBody(resolution)
				hash, e = c.HashRotationResolutionBody(resolution)
			default:
				t.Fatal("unexpected vector")
			}
			if err != nil || e != nil || hex.EncodeToString(wire) != v.CBORHex || hex.EncodeToString(hash[:]) != v.HashHex {
				t.Fatal("rotation canonical contract drift")
			}
		})
	}
	agent.Scopes = []string{"wallet.read", "transaction.prepare"}
	if b, e := c.EncodeAgentRotationBody(agent); e == nil || b != nil {
		t.Fatal("noncanonical Scope order accepted")
	}
	owner.ExpectedCredentialVersion = identitymodel.CredentialVersion(domaincore.MaxVersion)
	if b, e := c.EncodeOwnerRotationBody(owner); e == nil || b != nil {
		t.Fatal("generation overflow accepted")
	}
}
