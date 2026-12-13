package identity_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func TestAgentBindingPossessionIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../protocol/testdata/policy-manifest-v1/binding_proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Schema  string
		Vectors []struct{ Manifest, IssuedAt, Expiry, MessageCborHex, SigningHashHex, SignatureHex, SignedCborHex string }
	}
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Schema != "agent-wallet/policy-agent-possession-v1" || len(corpus.Vectors) != 3 {
		t.Fatal("wrong binding corpus")
	}
	c, _ := canonicalcbor.New()
	sig, _ := identityadapter.New(c)
	manifests := policyvectors.Load(t)
	for _, v := range corpus.Vectors {
		t.Run(v.Manifest, func(t *testing.T) {
			var manifest policyvectors.Vector
			for _, m := range manifests {
				if m.Name == v.Manifest {
					manifest = m
				}
			}
			m := manifest.Manifest(t)
			hash := model.ManifestHash(policyvectors.Hex(t, manifest.HashHex))
			proof, err := model.AgentBindingProofMessage(m, hash, identity.MessageTime(policyvectors.Number(t, v.IssuedAt)), identity.MessageTime(policyvectors.Number(t, v.Expiry)))
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := c.EncodeAgentRequest(proof)
			if err != nil || hex.EncodeToString(encoded) != v.MessageCborHex {
				t.Fatal("independent possession encoding mismatch", err)
			}
			h, err := c.HashAgentRequest(proof)
			if err != nil || hex.EncodeToString(h[:]) != v.SigningHashHex {
				t.Fatal("independent possession hash mismatch", err)
			}
			signed := identity.SignedAgentRequest{Message: proof, Signature: identity.MessageSignature(policyvectors.Hex(t, v.SignatureHex))}
			if err = sig.VerifyAgentRequest(context.Background(), m.Fields().Agent.Key.PublicKey, signed); err != nil {
				t.Fatal(err)
			}
			encoded, err = c.EncodeSignedAgentRequest(signed)
			if err != nil || hex.EncodeToString(encoded) != v.SignedCborHex {
				t.Fatal("independent signed possession mismatch", err)
			}
			decoded, err := c.DecodeSignedAgentRequest(policyvectors.Hex(t, v.SignedCborHex))
			if err != nil || decoded != signed {
				t.Fatal("independent possession decode mismatch", err)
			}
		})
	}
}
