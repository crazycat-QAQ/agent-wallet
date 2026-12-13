package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	"time"
)

// Fixed internal validation only; not wired into commands, routes, enrollment,
// activation, policy decisions, dynamic quota or transaction signing.
func newPolicyManifestVerifier() (*policyapp.ManifestVerifier, error) {
	codec, err := canonicalcbor.NewPolicyManifestCodec()
	if err != nil {
		return nil, err
	}
	signatures, err := identityadapter.NewPolicySignatures(codec)
	if err != nil {
		return nil, err
	}
	return policyapp.NewManifestVerifier(codec, signatures, func() time.Time { return time.Now().UTC() })
}

// Same Runtime/store as the instance. Public policy activation only; no new
// cache, secret export, transport route or transaction signer is constructed.
func newPolicyActivationService(r *keyruntime.KeyRuntime) (*keyruntime.PolicyActivations, error) {
	manifests, err := canonicalcbor.NewPolicyManifestCodec()
	if err != nil {
		return nil, err
	}
	signatures, err := identityadapter.NewPolicySignatures(manifests)
	if err != nil {
		return nil, err
	}
	bodies, err := canonicalcbor.NewPolicyActivationCodec()
	if err != nil {
		return nil, err
	}
	return keyruntime.NewPolicyActivationService(r, manifests, signatures, bodies)
}

// Transaction participant only. The policy activation use case supplies the
// trusted policy/root head, runtime barrier and shared commit.
func newPolicyAgentBindings() (*policyapp.AgentBindings, error) {
	codec, err := canonicalcbor.NewPolicyManifestCodec()
	if err != nil {
		return nil, err
	}
	manifestSignatures, err := identityadapter.NewPolicySignatures(codec)
	if err != nil {
		return nil, err
	}
	identitySignatures, err := newIdentitySignatures()
	if err != nil {
		return nil, err
	}
	return policyapp.NewAgentBindings(codec, manifestSignatures, identitySignatures, func() time.Time { return time.Now().UTC() })
}
