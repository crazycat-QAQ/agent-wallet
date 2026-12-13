package canonicalcbor_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func TestPolicyActivationIndependentVectors(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/policy-manifest-v1/activation_vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var corpus struct {
		Schema  string
		Vectors []struct{ Manifest, OperationID, PossessionHashHex, BodyCborHex, BodyHashHex, ResolutionOperationID, ResolutionCborHex, ResolutionHashHex, OwnerCborHex, OwnerSigningHashHex, OwnerProofHashHex string }
	}
	if e = json.Unmarshal(raw, &corpus); e != nil {
		t.Fatal(e)
	}
	if corpus.Schema != "agent-wallet/policy-activation-vectors/v1" || len(corpus.Vectors) != 3 {
		t.Fatal("wrong corpus")
	}
	bodies, _ := canonicalcbor.NewPolicyActivationCodec()
	messages, _ := canonicalcbor.New()
	signatures, _ := identityadapter.New(messages)
	manifests := policyvectors.Load(t)
	for _, v := range corpus.Vectors {
		t.Run(v.Manifest, func(t *testing.T) {
			var m policyvectors.Vector
			for _, candidate := range manifests {
				if candidate.Name == v.Manifest {
					m = candidate
				}
			}
			b := policy.ActivationBody{Scope: m.Fields(t).Scope, OperationID: core.OperationID(v.OperationID), ManifestHash: policy.ManifestHash(policyvectors.Hex(t, m.HashHex)), PossessionHash: identity.MessageDigest(policyvectors.Hex(t, v.PossessionHashHex))}
			wire, e := bodies.EncodePolicyActivationBody(b)
			if e != nil || hex.EncodeToString(wire) != v.BodyCborHex {
				t.Fatal("activation bytes", e)
			}
			h, e := bodies.HashPolicyActivationBody(b)
			if e != nil || hex.EncodeToString(h[:]) != v.BodyHashHex {
				t.Fatal("activation hash", e)
			}
			r := policy.ActivationResolutionBody{Scope: b.Scope, OperationID: core.OperationID(v.ResolutionOperationID), TargetOperationID: b.OperationID, TargetBodyHash: h}
			wire, e = bodies.EncodePolicyActivationResolution(r)
			if e != nil || hex.EncodeToString(wire) != v.ResolutionCborHex {
				t.Fatal("resolution bytes", e)
			}
			h, e = bodies.HashPolicyActivationResolution(r)
			if e != nil || hex.EncodeToString(h[:]) != v.ResolutionHashHex {
				t.Fatal("resolution hash", e)
			}
			owner, e := messages.DecodeSignedOwnerCommand(policyvectors.Hex(t, v.OwnerCborHex))
			if e != nil {
				t.Fatal(e)
			}
			h, e = messages.HashOwnerCommand(owner.Message)
			if e != nil || hex.EncodeToString(h[:]) != v.OwnerSigningHashHex {
				t.Fatal("Owner hash", e)
			}
			if e = signatures.VerifyOwnerCommand(context.Background(), identity.IdentityPublicKey(policyvectors.Hex(t, policyvectors.OwnerPublicHex)), owner); e != nil {
				t.Fatal(e)
			}
			if owner.Message.Header.BodyHash != identity.MessageDigest(policyvectors.Hex(t, v.BodyHashHex)) || owner.Message.Request.RequestID != v.OperationID {
				t.Fatal("Owner did not bind activation")
			}
		})
	}
}

func TestPolicyActivationBodyCommitsEveryFieldAndSeparatesResolution(t *testing.T) {
	c, _ := canonicalcbor.NewPolicyActivationCodec()
	m := policyvectors.Load(t)[0]
	b := policy.ActivationBody{Scope: m.Fields(t).Scope, OperationID: "activate-1", ManifestHash: policy.ManifestHash(policyvectors.Hex(t, m.HashHex))}
	base, e := c.HashPolicyActivationBody(b)
	if e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*policy.ActivationBody){"environment": func(b *policy.ActivationBody) { b.Scope.Environment = "prod" }, "instance": func(b *policy.ActivationBody) { b.Scope.Wallet.InstanceID = "other" }, "wallet": func(b *policy.ActivationBody) { b.Scope.Wallet.WalletID = "other" }, "key": func(b *policy.ActivationBody) { b.Scope.KeyRef = "other" }, "operation": func(b *policy.ActivationBody) { b.OperationID = "other" }, "manifest": func(b *policy.ActivationBody) { b.ManifestHash[0] ^= 1 }, "Agent proof": func(b *policy.ActivationBody) { b.PossessionHash[0] = 1 }} {
		t.Run(name, func(t *testing.T) {
			copy := b
			mutate(&copy)
			h, e := c.HashPolicyActivationBody(copy)
			if e != nil || h == base {
				t.Fatal("uncommitted field", e)
			}
		})
	}
	if _, e = c.HashPolicyActivationBody(policy.ActivationBody{}); e == nil {
		t.Fatal("zero accepted")
	}
	r := policy.ActivationResolutionBody{Scope: b.Scope, OperationID: "resolve-1", TargetOperationID: b.OperationID, TargetBodyHash: base}
	h, e := c.HashPolicyActivationResolution(r)
	if e != nil || h == base {
		t.Fatal("domain collision", e)
	}
	r.OperationID = r.TargetOperationID
	if _, e = c.HashPolicyActivationResolution(r); e == nil {
		t.Fatal("self-resolution accepted")
	}
}
