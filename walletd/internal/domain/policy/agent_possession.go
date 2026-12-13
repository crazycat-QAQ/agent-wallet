package policy

import (
	"encoding/hex"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const AgentBindingProofBody identity.BodyType = "agent.binding.v1"
const AgentBindingProofSession = "policy-agent-binding-v1"
const MaxBindingProofLifetimeMilliseconds = 15 * 60 * 1000

// Possession is a separate, short-lived Agent-domain signature over this exact
// ManifestHash. It grants no API scope and is never an Owner authorization.
// The hash must be computed by the trusted codec, not taken from client claims.
func AgentBindingProofMessage(manifest Manifest, hash ManifestHash, issued, expiry identity.MessageTime) (identity.AgentRequest, error) {
	if manifest.Validate() != nil || hash == (ManifestHash{}) || issued == 0 || expiry <= issued || expiry-issued > MaxBindingProofLifetimeMilliseconds {
		return identity.AgentRequest{}, core.ErrInvalidArgument
	}
	f := manifest.fields
	if issued < f.NotBefore || expiry > f.ExpiresAt {
		return identity.AgentRequest{}, core.ErrInvalidArgument
	}
	id := hex.EncodeToString(hash[:])
	m := identity.AgentRequest{
		Header:  identity.MessageHeader{APIVersion: 1, Domain: identity.DomainAgentRequest, Environment: f.Scope.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: f.Scope.Wallet.InstanceID, WalletID: f.Scope.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: f.Agent.Key.KeyID, CredentialVersion: core.StateVersion(f.Agent.CredentialVersion), BodyType: AgentBindingProofBody, BodyHash: identity.MessageDigest(hash)},
		AgentID: f.Agent.AgentID, Replay: identity.SessionReplay{MessageID: id, SessionID: AgentBindingProofSession, Sequence: 1, IssuedAt: issued, Expiry: expiry}, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: AgentBindingProofSession},
	}
	if err := m.Validate(); err != nil {
		return identity.AgentRequest{}, err
	}
	return m, nil
}
