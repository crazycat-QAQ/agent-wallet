package policy

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
)

// A candidate is a complete typed signed request/Plan, never a caller-supplied
// manifest or "verified" flag. Its origin, current policy and keys are resolved
// again here; Reserve/Gate must call this in their own UOW.
func (s *EVMPolicyEngine) AssessReplacement(ctx context.Context, tx storage.TxPorts, r model.Record) (out model.Assessment, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Assessment{}
		}
	}()
	if s == nil || ctx == nil || tx == nil || s.d.Replacements == nil || r.Validate() != nil || !r.Request.Body.Kind.UsesWalletPolicy() || r.Request.Proof.Agent == nil {
		return out, core.ErrInvalidArgument
	}
	now := s.d.Now()
	if !core.ValidTime(now) || now.Before(r.CreatedAt) || !now.Before(r.ValidUntil) {
		return out, core.ErrAuthorizationDenied
	}
	ref := r.Ref
	instance, e := tx.Instances().Get(ctx, ref.Wallet.InstanceID)
	if e != nil {
		return out, e
	}
	w, e := tx.Wallets().Get(ctx, ref.Wallet)
	if e != nil {
		return out, e
	}
	if instance.NodeRole != core.RoleLocal || instance.Environment != ref.Environment || w.State != core.WalletActive || w.Mode != core.WalletLocalHD {
		return out, core.ErrAuthorizationDenied
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, ref.Wallet.InstanceID)
	if e != nil || uint64(owner.Ref.CredentialVersion) != instance.OwnerPublicKeyVersion {
		return out, core.ErrAuthorizationDenied
	}
	h := r.Request.Proof.Header()
	a, e := tx.Identity().GetAgent(ctx, identity.AgentCredentialRef{Wallet: ref.Wallet, AgentID: r.Request.Proof.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
	if e != nil {
		return out, e
	}
	action, e := model.PrepareAction(r.Request.Body.Kind, identity.PrincipalAgent)
	if e != nil {
		return out, e
	}
	latest, e := tx.Identity().GetLatestAgentBinding(ctx, ref.Wallet)
	if e != nil || !policymodel.SameAgentCredential(a, latest) || a.Status != identity.CredentialActive || a.Key.KeyID != h.KeyID || !slices.Contains(a.Scopes, string(action)) || !slices.Contains(a.Scopes, string(identity.ActionTransactionConfirm)) {
		return out, core.ErrAuthorizationDenied
	}
	bodyHash, e := s.d.Replacements.HashReplacement(r.Request.Body)
	if e != nil || identity.MessageDigest(bodyHash) != h.BodyHash || h.BodyType != identity.BodyType(string(action)+".v1") {
		return out, core.ErrAuthenticationFailed
	}
	if e = s.d.IdentitySignatures.VerifyAgentRequest(ctx, a.Key.PublicKey, *r.Request.Proof.Agent); e != nil {
		return out, e
	}
	source, e := tx.Addresses().Get(ctx, r.Request.Body.Intent.Scope().From)
	if e != nil {
		return out, e
	}
	if source.PlanBinding() != r.Plan.Header().Binding {
		return out, core.ErrScopeMismatch
	}
	key, e := (LocalHDPolicyKeys{}).ResolvePolicyKey(ctx, tx, ref.Wallet)
	if e != nil {
		return out, e
	}
	p, e := tx.Policies().GetCurrent(ctx, ref.Wallet)
	if e != nil {
		return out, e
	}
	f := p.Signed.Manifest.Fields()
	if p.Head().Scope != key.Scope || p.RootIdentityHash != key.RootIdentityHash || !f.Agent.MatchesCredential(a) || f.Agent.Status != identity.CredentialActive {
		return out, core.ErrAuthorizationDenied
	}
	if e = s.activation.verifyPolicy(ctx, tx, p); e != nil {
		return out, e
	}
	activation, e := tx.Policies().GetActivation(ctx, core.OperationRef{Scope: core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}, OperationID: p.ActivationOperationID})
	if e != nil {
		return out, e
	}
	if e = s.activation.VerifyEvidence(ctx, tx, activation); e != nil {
		return out, e
	}
	if e = s.d.ActivationEvidence.VerifyPolicyActivation(ctx, tx, activation); e != nil {
		return out, e
	}
	if now.UnixMilli() < int64(f.NotBefore) || now.UnixMilli() >= int64(f.ExpiresAt) || f.Rules.TransactionCount == 0 || f.Rules.Rate.MaxRequests == 0 {
		return out, core.ErrAuthorizationDenied
	}
	params := r.Plan.Parameters()
	switch r.Request.Body.Intent.OperationKind() {
	case evm.NativeTransfer:
		i, _ := r.Request.Body.Intent.Native()
		e = s.d.Native.Verify(ctx, evm.NativeTransferPreparation{Intent: i, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, r.Plan)
	case evm.ERC20Transfer:
		i, _ := r.Request.Body.Intent.Token()
		e = s.d.ERC20.Verify(ctx, evm.ERC20TransferPreparation{Intent: i, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, r.Plan)
	case evm.TrustedContractCall:
		i, _ := r.Request.Body.Intent.Contract()
		e = s.d.Contract.Verify(ctx, evm.TrustedContractCallPreparation{Intent: i, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, r.Plan)
	default:
		return out, core.ErrAuthorizationDenied
	}
	if e != nil {
		return out, e
	}
	hash, e := s.d.Plans.HashPlan(r.Plan)
	if e != nil || hash != r.PlanHash {
		return out, core.ErrStorageFailure
	}
	for _, rule := range f.Rules.EVM {
		if rule.Selection == r.Plan.Header().Binding.Selection {
			result, e := r.Request.Body.Kind.EvaluateWalletPolicy(rule, r.Plan)
			if e != nil {
				return out, e
			}
			if result.Reason != evm.RulesPassed {
				return out, core.ErrAuthorizationDenied
			}
			rh, e := s.d.Manifests.HashRules(f.Rules)
			if e != nil {
				return out, e
			}
			return model.Assessment{Policy: p.Head(), RulesHash: rh, Rules: f.Rules.Clone(), Usage: result.Usage.Clone(), WalletVersion: w.Version, AgentVersion: a.Version, OwnerVersion: core.StateVersion(owner.Ref.CredentialVersion), NativeMetadata: rule.NativeMetadata, MaxVariants: rule.MaxVariantsPerNonce}, nil
		}
	}
	return out, core.ErrAuthorizationDenied
}
