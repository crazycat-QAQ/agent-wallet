package auth

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
)

// CurrentAgent revalidates an authenticator-issued principal within an existing
// UOW. It does not accept claims, mint a principal or consume replay.
func (s *Authenticators) CurrentAgent(ctx context.Context, tx storage.TxPorts, principal identity.PrincipalContext) (identity.AgentCredential, error) {
	v, err := s.currentAgent(ctx, tx, principal)
	if err != nil {
		return identity.AgentCredential{}, err
	}
	return v.agent.Clone(), nil
}

// CurrentLocalAgentPolicy returns the policy verified during this identity
// check. Nothing is cached on the principal or carried into the next UOW.
func (s *Authenticators) CurrentLocalAgentPolicy(ctx context.Context, tx storage.TxPorts, principal identity.PrincipalContext, wallet core.WalletRef) (policy.ManifestFields, error) {
	v, err := s.currentAgent(ctx, tx, principal)
	if err != nil {
		return policy.ManifestFields{}, err
	}
	if v.localPolicy == nil || v.wallet.Ref != wallet {
		return policy.ManifestFields{}, core.ErrAuthorizationDenied
	}
	return *v.localPolicy, nil
}

func (s *Authenticators) currentAgent(ctx context.Context, tx storage.TxPorts, principal identity.PrincipalContext) (authenticationSnapshot, error) {
	p, ok := principal.(*principalContext)
	if s == nil || ctx == nil || tx == nil || !ok || p == nil || p.kind != identity.PrincipalAgent {
		return authenticationSnapshot{}, core.ErrAuthenticationFailed
	}
	return validateCurrentPrincipal(ctx, tx, p, s.opts, s.now)
}

// VerifiedLocalAgentPolicy binds a local credential to the current Owner's
// signed manifest. Callers apply the time window at the point of use.
func VerifiedLocalAgentPolicy(c context.Context, tx storage.TxPorts, signatures protocol.PolicyManifestSignatures, env string, ref core.WalletRef, a identity.AgentCredential) (policy.ManifestFields, error) {
	if signatures == nil || ref != a.Ref.Wallet {
		return policy.ManifestFields{}, core.ErrAuthorizationDenied
	}
	head, x := tx.Policies().GetCurrent(c, ref)
	if x != nil {
		return policy.ManifestFields{}, x
	}
	f := head.Signed.Manifest.Fields()
	owner, x := tx.Identity().GetActiveOwner(c, ref.InstanceID)
	if x != nil {
		return policy.ManifestFields{}, x
	}
	if f.OwnerKeyID != owner.Key.KeyID || f.OwnerCredentialVersion != owner.Ref.CredentialVersion {
		return policy.ManifestFields{}, core.ErrAuthorizationDenied
	}
	if x = signatures.VerifyPolicyManifest(c, owner.Key.PublicKey, head.Signed); x != nil {
		return policy.ManifestFields{}, x
	}
	if f.Scope.Wallet != ref || f.Scope.Environment != env || f.Agent.Key != a.Key || f.Agent.AgentID != a.Ref.AgentID || f.Agent.CredentialVersion != a.Ref.CredentialVersion || f.Agent.BindingVersion != a.BindingVersion || !slices.Equal(a.Scopes, f.Agent.Scopes) {
		return policy.ManifestFields{}, core.ErrBindingConflict
	}
	return f, nil
}
