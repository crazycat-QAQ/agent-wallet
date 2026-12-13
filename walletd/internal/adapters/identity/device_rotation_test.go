package identity

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"os"
	"testing"
)

func TestDeviceRotationOpenSSLProofsAndKeyIsolation(t *testing.T) {
	c, e := canonicalcbor.New()
	if e != nil {
		t.Fatal(e)
	}
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	oldRaw, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	newRaw, _ := hex.DecodeString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
	var hash identitymodel.MessageDigest
	for i := range hash {
		hash[i] = 0x33
	}
	statement := identitymodel.DeviceRotationStatement{Body: identitymodel.DeviceRotationBody{InstanceID: "instance-1", OperationID: "rotate-1", DeviceID: "device-a", ExpectedCredentialVersion: 2, ExpectedRecordVersion: 3}, PreviousPublicKey: identitymodel.IdentityPublicKey(oldRaw), PublicKey: identitymodel.IdentityPublicKey(newRaw), OwnerCommandHash: hash}
	var catalog struct {
		Vectors []struct{ Name, PreviousSignatureHex, SignatureHex string }
	}
	raw, e := os.ReadFile("../../../../protocol/testdata/v1/credential_rotation_v1.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, &catalog); e != nil {
		t.Fatal(e)
	}
	var oldSignature, newSignature identitymodel.MessageSignature
	for _, v := range catalog.Vectors {
		if v.Name == "statement" {
			s, _ := hex.DecodeString(v.PreviousSignatureHex)
			oldSignature = identitymodel.MessageSignature(s)
			s, _ = hex.DecodeString(v.SignatureHex)
			newSignature = identitymodel.MessageSignature(s)
		}
	}
	ctx := context.Background()
	if e = a.VerifyDeviceRotation(ctx, statement.PreviousPublicKey, statement, oldSignature); e != nil {
		t.Fatal(e)
	}
	if e = a.VerifyDeviceRotation(ctx, statement.PublicKey, statement, newSignature); e != nil {
		t.Fatal(e)
	}
	seedRaw, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	seed, e := secretmodel.NewSecretBytes(seedRaw)
	clear(seedRaw)
	if e != nil {
		t.Fatal(e)
	}
	defer seed.Destroy()
	signed, e := a.SignDeviceRotation(ctx, seed, statement)
	if e != nil || signed != oldSignature {
		t.Fatal("Go differs from independent OpenSSL signing")
	}
	tampered := statement
	tampered.OwnerCommandHash[0] ^= 1
	if e = a.VerifyDeviceRotation(ctx, statement.PreviousPublicKey, tampered, oldSignature); e == nil {
		t.Fatal("tampered rotation proof accepted")
	}
	if e = a.VerifyDeviceRotation(ctx, statement.PublicKey, statement, oldSignature); e == nil {
		t.Fatal("old/new signatures interchangeable")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	signed, e = a.SignDeviceRotation(canceled, seed, statement)
	if e == nil || signed != (identitymodel.MessageSignature{}) {
		t.Fatal("canceled signing exposed proof")
	}
}
