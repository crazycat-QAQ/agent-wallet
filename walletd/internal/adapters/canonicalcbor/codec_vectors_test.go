package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"io"
	"os"
	"testing"
)

type goldenHeader struct {
	APIVersion        uint64                           `json:"apiVersion,string"`
	Domain            identitymodel.MessageDomain      `json:"domain"`
	Environment       string                           `json:"environment"`
	Resource          identitymodel.MessageResource    `json:"resource"`
	Algorithm         identitymodel.SignatureAlgorithm `json:"algorithm"`
	KeyIDHex          string                           `json:"keyIdHex"`
	CredentialVersion uint64                           `json:"credentialVersion,string"`
	BodyType          identitymodel.BodyType           `json:"bodyType"`
	BodyHashHex       string                           `json:"bodyHashHex"`
}

type goldenReplay struct {
	MessageID string `json:"messageId"`
	SessionID string `json:"sessionId"`
	Sequence  uint64 `json:"sequence,string"`
	IssuedAt  uint64 `json:"issuedAt,string"`
	Expiry    uint64 `json:"expiry,string"`
}

type goldenInput struct {
	Header                 goldenHeader                 `json:"header"`
	AgentID                string                       `json:"agentId"`
	Replay                 goldenReplay                 `json:"replay"`
	Request                identitymodel.RequestBinding `json:"request"`
	MessageID              string                       `json:"messageId"`
	CommandSequence        uint64                       `json:"commandSequence,string"`
	PreviousCommandHashHex string                       `json:"previousCommandHashHex"`
	IssuedAt               uint64                       `json:"issuedAt,string"`
	Expiry                 uint64                       `json:"expiry,string"`
	SenderInstanceID       domaincore.InstanceID        `json:"senderInstanceId"`
	SenderDeviceID         string                       `json:"senderDeviceId"`
	SenderRole             domaincore.NodeRole          `json:"senderRole"`
}

type goldenVector struct {
	Name           string      `json:"name"`
	Kind           string      `json:"kind"`
	Input          goldenInput `json:"input"`
	SignatureHex   string      `json:"signatureHex"`
	MessageCBORHex string      `json:"messageCborHex"`
	SignedCBORHex  string      `json:"signedCborHex"`
	SigningHashHex string      `json:"signingHashHex"`
}

type domainSentinel struct {
	Domain  identitymodel.MessageDomain `json:"domain"`
	CBORHex string                      `json:"cborHex"`
	HashHex string                      `json:"hashHex"`
}

type goldenFile struct {
	FormatVersion   uint64           `json:"formatVersion"`
	Profile         string           `json:"profile"`
	HashRule        string           `json:"hashRule"`
	IntegerInputs   string           `json:"integerInputs"`
	Vectors         []goldenVector   `json:"vectors"`
	DomainSentinels []domainSentinel `json:"domainSentinels"`
}

func loadGolden(t testing.TB) goldenFile {
	t.Helper()
	var result goldenFile
	raw, err := os.ReadFile("../../../../protocol/testdata/v1/canonical_messages_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil {
		t.Fatal(err)
	}
	if d.Decode(new(any)) != io.EOF || result.FormatVersion != 1 || len(result.Vectors) != 14 || len(result.DomainSentinels) != 6 {
		t.Fatal("golden file contract changed")
	}
	return result
}

func fixtureBytes(t testing.TB, value string, size int) []byte {
	t.Helper()
	b := unhex(t, value)
	if len(b) != size {
		t.Fatalf("fixture length %d, want %d", len(b), size)
	}
	return b
}

func (v goldenVector) signedValue(t testing.TB) any {
	t.Helper()
	h := v.Input.Header
	header := identitymodel.MessageHeader{APIVersion: h.APIVersion, Domain: h.Domain, Environment: h.Environment, Resource: h.Resource, Algorithm: h.Algorithm,
		KeyID: identitymodel.SigningKeyID(fixtureBytes(t, h.KeyIDHex, 32)), CredentialVersion: domaincore.StateVersion(h.CredentialVersion), BodyType: h.BodyType, BodyHash: identitymodel.MessageDigest(fixtureBytes(t, h.BodyHashHex, 32))}
	sig := identitymodel.MessageSignature(fixtureBytes(t, v.SignatureHex, 64))
	r := v.Input.Replay
	replay := identitymodel.SessionReplay{MessageID: r.MessageID, SessionID: r.SessionID, Sequence: r.Sequence, IssuedAt: identitymodel.MessageTime(r.IssuedAt), Expiry: identitymodel.MessageTime(r.Expiry)}
	switch v.Kind {
	case "agent":
		return identitymodel.SignedAgentRequest{Message: identitymodel.AgentRequest{Header: header, AgentID: v.Input.AgentID, Replay: replay, Request: v.Input.Request}, Signature: sig}
	case "owner", "recovery":
		message := identitymodel.OwnerCommand{Header: header, MessageID: v.Input.MessageID, Request: v.Input.Request, CommandSequence: v.Input.CommandSequence,
			PreviousCommandHash: identitymodel.MessageDigest(fixtureBytes(t, v.Input.PreviousCommandHashHex, 32)), IssuedAt: identitymodel.MessageTime(v.Input.IssuedAt), Expiry: identitymodel.MessageTime(v.Input.Expiry)}
		if v.Kind == "owner" {
			return identitymodel.SignedOwnerCommand{Message: message, Signature: sig}
		}
		return identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(message), Signature: sig}
	case "peer":
		return identitymodel.SignedPeerEnvelope{Message: identitymodel.PeerEnvelope{Header: header, SenderInstanceID: v.Input.SenderInstanceID, SenderDeviceID: v.Input.SenderDeviceID, SenderRole: v.Input.SenderRole, Replay: replay, Request: v.Input.Request}, Signature: sig}
	default:
		t.Fatal("unknown fixture kind")
		return nil
	}
}

// Test-only dispatch; the production port accepts concrete message types.
func encodeAndHash(c *Codec, value any) ([]byte, identitymodel.MessageDigest, error) {
	var b []byte
	var h identitymodel.MessageDigest
	var err error
	switch v := value.(type) {
	case identitymodel.SignedAgentRequest:
		b, err = c.EncodeAgentRequest(v.Message)
		if err == nil {
			h, err = c.HashAgentRequest(v.Message)
		}
	case identitymodel.SignedOwnerCommand:
		b, err = c.EncodeOwnerCommand(v.Message)
		if err == nil {
			h, err = c.HashOwnerCommand(v.Message)
		}
	case identitymodel.SignedRecoveryCommand:
		b, err = c.EncodeRecoveryCommand(v.Message)
		if err == nil {
			h, err = c.HashRecoveryCommand(v.Message)
		}
	case identitymodel.SignedPeerEnvelope:
		b, err = c.EncodePeerEnvelope(v.Message)
		if err == nil {
			h, err = c.HashPeerEnvelope(v.Message)
		}
	default:
		panic("test fixture type")
	}
	return b, h, err
}

func encodeSigned(c *Codec, value any) ([]byte, error) {
	switch v := value.(type) {
	case identitymodel.SignedAgentRequest:
		return c.EncodeSignedAgentRequest(v)
	case identitymodel.SignedOwnerCommand:
		return c.EncodeSignedOwnerCommand(v)
	case identitymodel.SignedRecoveryCommand:
		return c.EncodeSignedRecoveryCommand(v)
	case identitymodel.SignedPeerEnvelope:
		return c.EncodeSignedPeerEnvelope(v)
	default:
		panic("test fixture type")
	}
}

func decodeSigned(c *Codec, kind string, data []byte) (any, error) {
	switch kind {
	case "agent":
		return c.DecodeSignedAgentRequest(data)
	case "owner":
		return c.DecodeSignedOwnerCommand(data)
	case "recovery":
		return c.DecodeSignedRecoveryCommand(data)
	case "peer":
		return c.DecodeSignedPeerEnvelope(data)
	default:
		panic("test fixture kind")
	}
}

func TestCanonicalMessageGoldenVectors(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range loadGolden(t).Vectors {
		t.Run(v.Name, func(t *testing.T) {
			value := v.signedValue(t)
			b, hash, err := encodeAndHash(c, value)
			if err != nil || !bytes.Equal(b, unhex(t, v.MessageCBORHex)) || !bytes.Equal(hash[:], fixtureBytes(t, v.SigningHashHex, 32)) {
				t.Fatalf("message/hash differs from independent reference: %v", err)
			}
			wire, err := encodeSigned(c, value)
			if err != nil || !bytes.Equal(wire, unhex(t, v.SignedCBORHex)) {
				t.Fatalf("signed envelope differs: %v", err)
			}
			decoded, err := decodeSigned(c, v.Kind, unhex(t, v.SignedCBORHex))
			if err != nil || decoded != value {
				t.Fatalf("decoded reference differs: %v", err)
			}
			// An independently fixed full envelope must not be mistaken for the
			// Message preimage. Domain bytes are neither omitted nor NUL-terminated.
			if hash == identitymodel.MessageDigest(sha256.Sum256(b)) || hash == hashCanonical(v.Input.Header.Domain, wire) || hash == hashCanonical(v.Input.Header.Domain+"\x00", b) {
				t.Fatal("wrong hash scope/prefix")
			}
			for _, other := range []string{"agent", "owner", "recovery", "peer"} {
				if other == v.Kind {
					continue
				}
				if _, err := decodeSigned(c, other, wire); err != domaincore.ErrInvalidMessageEncoding {
					t.Fatal("cross-family envelope accepted")
				}
			}
			clear(b)
			clear(wire)
			b2, h2, err := encodeAndHash(c, decoded)
			if err != nil || h2 != hash || !bytes.Equal(b2, unhex(t, v.MessageCBORHex)) {
				t.Fatal("mutable output or input retained")
			}
		})
	}
}

func TestAllDomainGoldenSentinelsAndCrossVerification(t *testing.T) {
	known := map[identitymodel.MessageDomain]bool{identitymodel.DomainAgentRequest: false, identitymodel.DomainOwnerCommand: false, identitymodel.DomainRecoveryCommand: false, identitymodel.DomainPeerEnvelope: false, identitymodel.DomainAuditEvent: false, identitymodel.DomainPolicyManifest: false}
	// Test-only fixture signer. No production signing adapter/API is introduced.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	defer clear(key)
	pub := key.Public().(ed25519.PublicKey)
	var hashes []identitymodel.MessageDigest
	for _, v := range loadGolden(t).DomainSentinels {
		if seen, ok := known[v.Domain]; !ok || seen {
			t.Fatal("unknown/duplicate domain fixture")
		}
		known[v.Domain] = true
		b := unhex(t, v.CBORHex)
		if !bytes.Equal(b, []byte{0xa1, 0x01, 0x00}) {
			t.Fatal("domain sentinel changed")
		}
		h := hashCanonical(v.Domain, b)
		if !bytes.Equal(h[:], fixtureBytes(t, v.HashHex, 32)) {
			t.Fatalf("domain %s hash changed", v.Domain)
		}
		hashes = append(hashes, h)
	}
	for _, seen := range known {
		if !seen {
			t.Fatal("missing domain fixture")
		}
	}
	for i, h := range hashes {
		signature := ed25519.Sign(key, h[:])
		for j, other := range hashes {
			if ed25519.Verify(pub, other[:], signature) != (i == j) {
				t.Fatal("signature crossed domain")
			}
		}
	}
}
