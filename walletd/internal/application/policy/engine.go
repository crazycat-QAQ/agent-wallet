package policy

import (
	"bytes"
	"context"
	"errors"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

type EVMPolicyDependencies struct {
	Replacements       evmports.ReplacementCodec
	Store              storage.UnitOfWork
	Manifests          protocol.PolicyManifestCodec
	ManifestSignatures protocol.PolicyManifestSignatures
	ActivationBodies   protocol.PolicyActivationCodec
	IdentityCodec      protocol.CanonicalCodec
	IdentitySignatures protocol.IdentitySignatures
	ActivationEvidence authports.PolicyActivationEvidenceVerifier
	Intents            evmports.IntentCodec
	Plans              evmports.PlanCodec
	Confirmations      evmports.ConfirmationCodec
	Native             evmports.NativeTransferCodec
	ERC20              evmports.ERC20TransferCodec
	Contract           evmports.TrustedContractCallCodec
	Capabilities       chain.KeyCapabilities
	Now                func() time.Time
}

// Evaluation never commits authorization, consumes proof, updates Job, reserves
// quota or signs. Future Reserve/Gate must re-evaluate within their own UOW.
type EVMPolicyEngine struct {
	d          EVMPolicyDependencies
	activation *ActivationEngine
}

func NewEVMPolicyEngine(d EVMPolicyDependencies) (*EVMPolicyEngine, error) {
	for _, v := range []any{d.Store, d.Manifests, d.ManifestSignatures, d.ActivationBodies, d.IdentityCodec, d.IdentitySignatures, d.ActivationEvidence, d.Intents, d.Plans, d.Confirmations, d.Native, d.ERC20, d.Contract} {
		if nilDependency(v) {
			return nil, core.ErrInvalidArgument
		}
	}
	if d.Now == nil || d.Capabilities.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	activation, e := NewActivationEngine(d.Manifests, d.ManifestSignatures, d.ActivationBodies, d.IdentityCodec, d.IdentitySignatures, LocalHDPolicyKeys{}, d.Now)
	if e != nil {
		return nil, e
	}
	return &EVMPolicyEngine{d, activation}, nil
}
func (s *EVMPolicyEngine) Evaluate(ctx context.Context, ref job.JobRef) (out model.Decision, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Decision{}
		}
	}()
	if s == nil || s.activation == nil || nilDependency(s.d.Store) || s.d.Now == nil || ctx == nil || ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = s.EvaluateInTransaction(tx.Context(), tx, ref)
		return e
	})
	if err != nil {
		return model.Decision{}, err
	}
	return out.Clone(), nil
}
func (s *EVMPolicyEngine) EvaluateInTransaction(ctx context.Context, tx storage.TxPorts, ref job.JobRef) (model.Decision, error) {
	return s.evaluate(ctx, tx, ref, "")
}

// Internal post-COMMIT check for the SAME durable signing attempt only. This
// does not create a new authorization or allow Unknown/Recovery to re-sign.
func (s *EVMPolicyEngine) EvaluateForGateInTransaction(ctx context.Context, tx storage.TxPorts, ref job.JobRef, attempt string) (model.Decision, error) {
	if !core.ValidToken(attempt, core.MaxIdentifierBytes) {
		return model.Decision{}, core.ErrInvalidArgument
	}
	return s.evaluate(ctx, tx, ref, attempt)
}
func (s *EVMPolicyEngine) evaluate(ctx context.Context, tx storage.TxPorts, ref job.JobRef, attempt string) (out model.Decision, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Decision{}
		}
	}()
	if s == nil || s.activation == nil || s.d.Now == nil || nilDependency(tx) || ctx == nil || ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	started := s.d.Now()
	if !core.ValidTime(started) || started.UnixMilli() <= 0 {
		return out, core.ErrAuthorizationUnavailable
	}
	current, e := tx.Transactions().GetJob(ctx, ref)
	if e != nil {
		return out, e
	}
	if started.Before(current.UpdatedAt) {
		return out, core.ErrAuthorizationUnavailable
	}
	w, e := tx.Wallets().Get(ctx, ref.Wallet)
	if e != nil {
		return out, e
	}
	out = model.Decision{Target: ref, Plan: current.Plan, JobVersion: current.Version, ConfirmationProofHash: current.ConfirmationProofHash, Agent: current.Agent, WalletVersion: w.Version, Outcome: model.PolicyDenied, EvaluatedAt: started}
	deny := func(reason model.DecisionReason) (model.Decision, error) {
		if e := ctx.Err(); e != nil {
			return model.Decision{}, e
		}
		finished := s.d.Now()
		if !core.ValidTime(finished) || finished.Before(started) {
			return model.Decision{}, core.ErrAuthorizationUnavailable
		}
		out.EvaluatedAt = finished
		out.Outcome = model.PolicyDenied
		out.Reason = reason
		out.EVM.Rules.Usage = evm.PolicyUsage{}
		if e := out.Validate(); e != nil {
			return model.Decision{}, core.ErrAuthorizationUnavailable
		}
		return out, nil
	}
	instance, e := tx.Instances().Get(ctx, ref.Wallet.InstanceID)
	if e != nil {
		return out, e
	}
	if instance.NodeRole != core.RoleLocal || instance.Environment != ref.Environment || instance.State != core.InstanceInitialized || w.Mode != core.WalletLocalHD {
		return out, core.ErrScopeMismatch
	}
	currentOwner, e := tx.Identity().GetActiveOwner(ctx, ref.Wallet.InstanceID)
	if e != nil {
		return out, e
	}
	if currentOwner.Validate() != nil || currentOwner.Ref.CredentialVersion != identity.CredentialVersion(instance.OwnerPublicKeyVersion) {
		return out, core.ErrStorageFailure
	}
	if w.State != core.WalletActive {
		return deny(model.WalletInactive)
	}
	ready := attempt == "" && current.State == job.AgentConfirmed && current.Attempt == (job.SigningAttempt{})
	if attempt != "" {
		ready = current.State == job.SigningPending && current.Attempt.ID == attempt && current.Result == (job.SigningResult{})
		out.AttemptID = attempt
	}
	if !ready || current.PlanState != job.PlanConfirmed {
		return deny(model.JobNotReady)
	}
	prepared, e := tx.Transactions().GetPrepared(ctx, ref)
	if e != nil {
		return out, e
	}
	if !prepared.ValidUntil.IsZero() && !started.Before(prepared.ValidUntil) {
		return deny(model.PlanExpired)
	}
	confirmed, e := tx.Transactions().GetConfirmation(ctx, ref)
	if e != nil {
		return out, e
	}
	if confirmed.Job.ConfirmationProofHash != current.ConfirmationProofHash || confirmed.Job.Plan != current.Plan || confirmed.Job.Agent != current.Agent || confirmed.Request.Body.NonceGeneration != prepared.NonceGeneration {
		return out, core.ErrStorageFailure
	}
	agent, e := tx.Identity().GetAgent(ctx, current.Agent.Credential)
	if e != nil {
		return out, e
	}
	out.AgentRecordVersion = agent.Version
	if agent.Status != identity.CredentialActive {
		return deny(model.AgentInactive)
	}
	latest, e := tx.Identity().GetLatestAgentBinding(ctx, ref.Wallet)
	if e != nil {
		return out, e
	}
	if !model.SameAgentCredential(agent, latest) || agent.BindingVersion != current.Agent.BindingVersion || agent.Key.KeyID != current.Agent.KeyID {
		return deny(model.AgentMismatch)
	}
	if !slices.Contains(agent.Scopes, string(identity.ActionTransactionConfirm)) {
		return deny(model.AgentMismatch)
	}
	key, e := (LocalHDPolicyKeys{}).ResolvePolicyKey(ctx, tx, ref.Wallet)
	if e != nil {
		return out, e
	}
	if key.Scope.KeyRef != current.Binding.KeyRef || key.RootIdentityHash != current.Binding.RootIdentityHash {
		return out, core.ErrScopeMismatch
	}
	policy, e := tx.Policies().GetCurrent(ctx, ref.Wallet)
	if errors.Is(e, core.ErrNotFound) {
		return deny(model.MissingPolicy)
	}
	if e != nil {
		return out, e
	}
	f := policy.Signed.Manifest.Fields()
	if f.OwnerCredentialVersion > currentOwner.Ref.CredentialVersion {
		return out, core.ErrStorageFailure
	}
	if policy.Validate() != nil || policy.Head().Scope != key.Scope || policy.RootIdentityHash != key.RootIdentityHash {
		return out, core.ErrScopeMismatch
	}
	if e = s.activation.verifyPolicy(ctx, tx, policy); e != nil {
		return out, e
	}
	rulesHash, e := s.d.Manifests.HashRules(f.Rules)
	if e != nil {
		return out, e
	}
	activationRef := core.OperationRef{Scope: core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}, OperationID: policy.ActivationOperationID}
	out.Policy = model.EvaluationPolicy{Head: policy.Head(), RulesHash: rulesHash, Activation: activationRef}
	activation, e := tx.Policies().GetActivation(ctx, activationRef)
	if e != nil {
		return out, e
	}
	if e = s.activation.VerifyEvidence(ctx, tx, activation); e != nil {
		return out, e
	}
	if e = s.d.ActivationEvidence.VerifyPolicyActivation(ctx, tx, activation); e != nil {
		return out, e
	}
	hash, e := s.d.Manifests.HashManifest(policy.Signed.Manifest)
	if e != nil || hash != policy.Hash || activation.Body.ManifestHash != policy.Hash || activation.Result.PolicyVersion != f.PolicyVersion || activation.RootIdentityHash != key.RootIdentityHash {
		return out, core.ErrStorageFailure
	}
	if !f.Agent.MatchesCredential(agent) || activation.Result.CredentialRecordVersion != agent.Version || f.Agent.Status != identity.CredentialActive {
		return deny(model.AgentMismatch)
	}
	at := identity.MessageTime(started.UnixMilli())
	if at < f.NotBefore {
		return deny(model.PolicyNotStarted)
	}
	if at >= f.ExpiresAt {
		return deny(model.PolicyExpired)
	}
	// Recheck both signed requests and full canonical confirmation against the
	// persisted Prepare. Canonical hashes alone do not establish ABI semantics.
	source, e := tx.Addresses().Get(ctx, prepared.Intent.Scope().From)
	if e != nil {
		return out, e
	}
	if source.PlanBinding() != current.Binding {
		return out, core.ErrScopeMismatch
	}
	ih, e := s.d.Intents.HashIntent(prepared.Intent)
	if e != nil || ih != prepared.Proof.Message.Header.BodyHash {
		return out, core.ErrStorageFailure
	}
	if e = s.d.IdentitySignatures.VerifyAgentRequest(ctx, agent.Key.PublicKey, prepared.Proof); e != nil {
		return out, e
	}
	expectedBody, e := s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: ref, Plan: prepared.Plan, NonceGeneration: prepared.NonceGeneration, JobVersion: prepared.Job.Version, ValidUntil: prepared.ValidUntil})
	if e != nil {
		return out, e
	}
	actualBody, e := s.d.Confirmations.EncodeConfirmation(confirmed.Request.Body)
	if e != nil || !bytes.Equal(actualBody, expectedBody) {
		return out, core.ErrStorageFailure
	}
	ch, e := s.d.Confirmations.HashConfirmation(confirmed.Request.Body)
	if e != nil || ch != confirmed.Request.Proof.Message.Header.BodyHash {
		return out, core.ErrStorageFailure
	}
	if e = s.d.IdentitySignatures.VerifyAgentRequest(ctx, agent.Key.PublicKey, confirmed.Request.Proof); e != nil {
		return out, e
	}
	ph, e := s.d.Plans.HashPlan(prepared.Plan)
	if e != nil || ph != current.Plan.Hash {
		return out, core.ErrStorageFailure
	}
	params := prepared.Plan.Parameters()
	switch prepared.Intent.OperationKind() {
	case evm.NativeTransfer:
		v, _ := prepared.Intent.Native()
		e = s.d.Native.Verify(ctx, evm.NativeTransferPreparation{Intent: v, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, prepared.Plan)
	case evm.ERC20Transfer:
		v, _ := prepared.Intent.Token()
		e = s.d.ERC20.Verify(ctx, evm.ERC20TransferPreparation{Intent: v, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, prepared.Plan)
	case evm.TrustedContractCall:
		v, _ := prepared.Intent.Contract()
		e = s.d.Contract.Verify(ctx, evm.TrustedContractCallPreparation{Intent: v, Source: source, Capabilities: s.d.Capabilities, Parameters: params}, prepared.Plan)
	default:
		return out, core.ErrAuthorizationDenied
	}
	if e != nil {
		return out, e
	}
	lease, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if e != nil {
		return out, e
	}
	slot, e := tx.Nonces().Slot(ctx, lease.Account, lease.Nonce)
	if e != nil {
		return out, e
	}
	cursor, e := tx.Nonces().Cursor(ctx, lease.Account)
	if e != nil {
		return out, e
	}
	out.EVM.Generation = lease.Generation
	out.EVM.SlotVersion = slot.Version
	out.EVM.AccountVersion = cursor.Version
	if lease.Generation != prepared.NonceGeneration || lease.Nonce != params.Nonce || slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != lease.Generation {
		return deny(model.NonceMismatch)
	}
	if f.Rules.TransactionCount == 0 {
		return deny(model.TransactionCountDisabled)
	}
	if f.Rules.Rate.MaxRequests == 0 {
		return deny(model.RequestRateDisabled)
	}
	var selected *evm.PolicyRules
	for _, rule := range f.Rules.EVM {
		if rule.Selection == current.Binding.Selection {
			v := rule
			selected = &v
			break
		}
	}
	if selected == nil {
		return deny(model.ChainDenied)
	}
	result, e := evm.EvaluatePolicyRules(*selected, prepared.Plan)
	if e != nil {
		return out, e
	}
	out.EVM.Rules = result
	finished := s.d.Now()
	if !core.ValidTime(finished) || finished.Before(started) {
		return out, core.ErrAuthorizationUnavailable
	}
	out.EvaluatedAt = finished
	if e = ctx.Err(); e != nil {
		return out, e
	}
	if !prepared.ValidUntil.IsZero() && !finished.Before(prepared.ValidUntil) {
		return deny(model.PlanExpired)
	}
	if identity.MessageTime(finished.UnixMilli()) >= f.ExpiresAt {
		return deny(model.PolicyExpired)
	}
	if result.Reason != evm.RulesPassed {
		return deny(model.EVMRuleDenied)
	}
	out.Outcome = model.StaticRulesPassed
	out.Reason = model.DecisionPassed
	if out.Validate() != nil {
		return model.Decision{}, core.ErrAuthorizationUnavailable
	}
	return out.Clone(), nil
}
