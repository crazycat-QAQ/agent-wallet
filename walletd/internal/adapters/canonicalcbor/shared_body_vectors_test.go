package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"reflect"
	"strconv"
	"testing"
)

type sharedBodyCase struct {
	Name, Kind, ExpectedFile, ExpectedIndex string
	Input                                   map[string]json.RawMessage
}

func (v sharedBodyCase) exact(t testing.TB, fields ...string) {
	t.Helper()
	if len(v.Input) != len(fields) {
		t.Fatal("body input field count changed")
	}
	for _, field := range fields {
		if _, ok := v.Input[field]; !ok {
			t.Fatal("missing body field", field)
		}
	}
}

func (v sharedBodyCase) text(t testing.TB, field string) string {
	t.Helper()
	var s *string
	if json.Unmarshal(v.Input[field], &s) != nil || s == nil {
		t.Fatal("invalid text field", field)
	}
	return *s
}

func (v sharedBodyCase) number(t testing.TB, field string) uint64 {
	t.Helper()
	s := v.text(t, field)
	n, e := strconv.ParseUint(s, 10, 64)
	if e != nil || strconv.FormatUint(n, 10) != s {
		t.Fatal("noncanonical fixture integer", field)
	}
	return n
}

func (v sharedBodyCase) binary(t testing.TB, field string) []byte {
	t.Helper()
	return fixtureBytes(t, v.text(t, field), 32)
}

func bodyAnswer[T any](t testing.TB, value T, encode func(T) ([]byte, error), hash func(T) (identitymodel.MessageDigest, error)) ([]byte, identitymodel.MessageDigest) {
	t.Helper()
	b, e := encode(value)
	if e != nil {
		t.Fatal(e)
	}
	h, e := hash(value)
	if e != nil {
		t.Fatal(e)
	}
	return b, h
}

// Map field numbers below come directly from the protocol and shared JSON,
// not production DTOs. The independent encoder/decoder never calls a codec.
func sharedBody(t testing.TB, c *Codec, v sharedBodyCase) (referenceMap, identitymodel.MessageDomain, []byte, identitymodel.MessageDigest) {
	t.Helper()
	id, op := domaincore.InstanceID(v.text(t, "instanceId")), domaincore.OperationID(v.text(t, "operationId"))
	if v.Kind == "init" {
		v.exact(t, "instanceId", "operationId", "nodeRole", "environment", "ownerPublicKeyHex")
		public := v.binary(t, "ownerPublicKeyHex")
		intent := identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: id, NodeRole: domaincore.NodeRole(v.text(t, "nodeRole")), Environment: v.text(t, "environment")}, OperationID: op, OwnerPublicKey: identitymodel.IdentityPublicKey(public)}
		b, h := bodyAnswer(t, intent, c.EncodeInstanceInitIntent, c.HashInstanceInitIntent)
		return referenceMap{1: uint64(1), 2: string(id), 3: string(op), 4: string(intent.NodeRole), 5: intent.Environment, 6: public, 7: uint64(1)}, identitymodel.DomainInstanceInitIntent, b, h
	}
	if v.Kind == "resolution" {
		v.exact(t, "instanceId", "operationId", "targetWalletId", "targetOperationId", "principalKind", "bodyHashHex")
		value := identitymodel.RotationResolutionBody{InstanceID: id, OperationID: op, Target: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: id, WalletID: domaincore.WalletID(v.text(t, "targetWalletId"))}, OperationID: domaincore.OperationID(v.text(t, "targetOperationId"))}, Kind: identitymodel.PrincipalType(v.text(t, "principalKind")), BodyHash: identitymodel.MessageDigest(v.binary(t, "bodyHashHex"))}
		b, h := bodyAnswer(t, value, c.EncodeRotationResolutionBody, c.HashRotationResolutionBody)
		return referenceMap{1: uint64(1), 2: string(id), 3: string(op), 4: string(value.Target.Scope.WalletID), 5: string(value.Target.OperationID), 6: string(value.Kind), 7: value.BodyHash[:]}, identitymodel.DomainRotationResolutionBody, b, h
	}
	credential, record := v.number(t, "expectedCredentialVersion"), v.number(t, "expectedRecordVersion")
	switch v.Kind {
	case "owner":
		v.exact(t, "instanceId", "operationId", "expectedCredentialVersion", "expectedRecordVersion", "publicKeyHex")
		public := v.binary(t, "publicKeyHex")
		value := identitymodel.OwnerRotationBody{InstanceID: id, OperationID: op, ExpectedCredentialVersion: identitymodel.CredentialVersion(credential), ExpectedRecordVersion: domaincore.StateVersion(record), PublicKey: identitymodel.IdentityPublicKey(public)}
		b, h := bodyAnswer(t, value, c.EncodeOwnerRotationBody, c.HashOwnerRotationBody)
		return referenceMap{1: uint64(1), 2: string(id), 3: string(op), 4: credential, 5: record, 6: credential + 1, 7: public}, identitymodel.DomainOwnerRotationBody, b, h
	case "agent":
		v.exact(t, "instanceId", "operationId", "expectedCredentialVersion", "expectedRecordVersion", "publicKeyHex", "walletId", "agentId", "expectedBindingVersion", "scopes")
		public, binding := v.binary(t, "publicKeyHex"), v.number(t, "expectedBindingVersion")
		var scopes []string
		if json.Unmarshal(v.Input["scopes"], &scopes) != nil {
			t.Fatal("invalid scopes")
		}
		value := identitymodel.AgentRotationBody{Wallet: domaincore.WalletRef{InstanceID: id, WalletID: domaincore.WalletID(v.text(t, "walletId"))}, OperationID: op, AgentID: v.text(t, "agentId"), ExpectedCredentialVersion: identitymodel.CredentialVersion(credential), ExpectedRecordVersion: domaincore.StateVersion(record), ExpectedBindingVersion: domaincore.StateVersion(binding), PublicKey: identitymodel.IdentityPublicKey(public), Scopes: scopes}
		b, h := bodyAnswer(t, value, c.EncodeAgentRotationBody, c.HashAgentRotationBody)
		items := make([]any, len(scopes))
		for i, s := range scopes {
			items[i] = s
		}
		return referenceMap{1: uint64(1), 2: string(id), 3: string(value.Wallet.WalletID), 4: string(op), 5: value.AgentID, 6: credential, 7: record, 8: binding, 9: credential + 1, 10: binding + 1, 11: public, 12: items}, identitymodel.DomainAgentRotationBody, b, h
	case "device", "statement":
		fields := []string{"instanceId", "operationId", "expectedCredentialVersion", "expectedRecordVersion", "deviceId"}
		if v.Kind == "statement" {
			fields = append(fields, "previousPublicKeyHex", "publicKeyHex", "ownerCommandHashHex")
		}
		v.exact(t, fields...)
		value := identitymodel.DeviceRotationBody{InstanceID: id, OperationID: op, DeviceID: v.text(t, "deviceId"), ExpectedCredentialVersion: identitymodel.CredentialVersion(credential), ExpectedRecordVersion: domaincore.StateVersion(record)}
		fieldsMap := referenceMap{1: uint64(1), 2: string(id), 3: string(op), 4: value.DeviceID, 5: credential, 6: record, 7: credential + 1}
		if v.Kind == "device" {
			b, h := bodyAnswer(t, value, c.EncodeDeviceRotationBody, c.HashDeviceRotationBody)
			return fieldsMap, identitymodel.DomainDeviceRotationBody, b, h
		}
		statement := identitymodel.DeviceRotationStatement{Body: value, PreviousPublicKey: identitymodel.IdentityPublicKey(v.binary(t, "previousPublicKeyHex")), PublicKey: identitymodel.IdentityPublicKey(v.binary(t, "publicKeyHex")), OwnerCommandHash: identitymodel.MessageDigest(v.binary(t, "ownerCommandHashHex"))}
		b, h := bodyAnswer(t, statement, c.EncodeDeviceRotationStatement, c.HashDeviceRotationStatement)
		return referenceMap{1: uint64(1), 2: fieldsMap, 3: statement.PreviousPublicKey[:], 4: statement.PublicKey[:], 5: statement.OwnerCommandHash[:]}, identitymodel.DomainDeviceRotationStatement, b, h
	}
	t.Fatal("unknown body kind")
	return nil, "", nil, identitymodel.MessageDigest{}
}

func TestSharedBodyInputsIndependentGoReference(t *testing.T) {
	var catalog struct {
		FormatVersion string
		Vectors       []sharedBodyCase
	}
	var initial []struct{ CBORHex, HashHex string }
	var rotation struct {
		Vectors []struct{ Name, Domain, CBORHex, HashHex string }
	}
	sharedJSON(t, "body_inputs_v1.json", &catalog)
	sharedJSON(t, "instance_init_v1.json", &initial)
	sharedJSON(t, "credential_rotation_v1.json", &rotation)
	if catalog.FormatVersion != "1" || len(catalog.Vectors) != 9 {
		t.Fatal("body catalog changed")
	}
	c, e := New()
	if e != nil {
		t.Fatal(e)
	}
	seen := make(map[string]bool)
	for _, v := range catalog.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			i, e := strconv.ParseUint(v.ExpectedIndex, 10, 32)
			if e != nil || strconv.FormatUint(i, 10) != v.ExpectedIndex {
				t.Fatal("invalid answer index")
			}
			join := v.ExpectedFile + ":" + v.ExpectedIndex
			if seen[join] {
				t.Fatal("duplicate body answer link")
			}
			seen[join] = true
			var cborHex, hashHex, expectedDomain string
			switch v.ExpectedFile {
			case "instance_init_v1.json":
				if v.Kind != "init" || i >= uint64(len(initial)) {
					t.Fatal("bad initialization link")
				}
				cborHex, hashHex, expectedDomain = initial[i].CBORHex, initial[i].HashHex, string(identitymodel.DomainInstanceInitIntent)
			case "credential_rotation_v1.json":
				if i >= uint64(len(rotation.Vectors)) || rotation.Vectors[i].Name != v.Kind {
					t.Fatal("bad rotation link")
				}
				answer := rotation.Vectors[i]
				cborHex, hashHex, expectedDomain = answer.CBORHex, answer.HashHex, answer.Domain
			default:
				t.Fatal("unknown answer file")
			}
			fields, d, wire, h := sharedBody(t, c, v)
			independent, e := referenceEncode(fields)
			if e != nil || hex.EncodeToString(independent) != cborHex || !bytes.Equal(wire, independent) || string(d) != expectedDomain {
				t.Fatal("body encode differs from independent answer")
			}
			tree, e := referenceDecode(unhex(t, cborHex))
			if e != nil || !reflect.DeepEqual(tree, fields) {
				t.Fatal("independent body decode changed fields")
			}
			digest := sha256.Sum256(append([]byte(d), independent...))
			if hex.EncodeToString(digest[:]) != hashHex || h != identitymodel.MessageDigest(digest) {
				t.Fatal("body domain/hash drift")
			}
		})
	}
}
