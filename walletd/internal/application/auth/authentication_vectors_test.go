package auth

import (
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func TestAuthenticatedProofHashIndependentVectors(t *testing.T) {
	var expected struct {
		Vectors []struct{ Name, Kind, ProofHashHex string }
	}
	raw, err := os.ReadFile("../../../../protocol/testdata/v1/authenticated_proofs_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	var source struct {
		Messages []struct{ Name, Kind, MessageHashHex, SignedCBORHex string }
	}
	raw, err = os.ReadFile("../../../../protocol/testdata/v1/ed25519_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	if len(expected.Vectors) != 14 || len(source.Messages) != 14 {
		t.Fatal("incomplete proof vectors")
	}
	c, err := canonicalcbor.New()
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range expected.Vectors {
		input := source.Messages[i]
		if input.Name != v.Name || input.Kind != v.Kind {
			t.Fatal("vector identity changed")
		}
		wire, e := hex.DecodeString(input.SignedCBORHex)
		if e != nil {
			t.Fatal(e)
		}
		var d identitymodel.MessageDomain
		var signing identitymodel.MessageDigest
		switch v.Kind {
		case "agent":
			d = identitymodel.DomainAgentRequest
			m, err := c.DecodeSignedAgentRequest(wire)
			if err != nil {
				t.Fatal(err)
			}
			signing, e = c.HashAgentRequest(m.Message)
		case "owner":
			d = identitymodel.DomainOwnerCommand
			m, err := c.DecodeSignedOwnerCommand(wire)
			if err != nil {
				t.Fatal(err)
			}
			signing, e = c.HashOwnerCommand(m.Message)
		case "recovery":
			d = identitymodel.DomainRecoveryCommand
			m, err := c.DecodeSignedRecoveryCommand(wire)
			if err != nil {
				t.Fatal(err)
			}
			signing, e = c.HashRecoveryCommand(m.Message)
		case "peer":
			d = identitymodel.DomainPeerEnvelope
			m, err := c.DecodeSignedPeerEnvelope(wire)
			if err != nil {
				t.Fatal(err)
			}
			signing, e = c.HashPeerEnvelope(m.Message)
		default:
			t.Fatal("unknown vector kind")
		}
		if e != nil || hex.EncodeToString(signing[:]) != input.MessageHashHex {
			t.Fatal("existing SigningHash changed")
		}
		proof := authenticatedProofHash(d, wire)
		if hex.EncodeToString(proof[:]) != v.ProofHashHex || proof == signing {
			t.Fatal("ProofHash differs from independent reference")
		}
		wire[len(wire)-1] ^= 1
		if authenticatedProofHash(d, wire) == proof {
			t.Fatal("ProofHash excludes signature")
		}
	}
}
