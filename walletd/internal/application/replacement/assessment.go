package replacement

import (
	"context"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

func (s *Service) assess(ctx context.Context, tx storage.TxPorts, r model.Record, preparing bool) (out model.Assessment, err error) {
	if _, e := tx.Nonces().Cursor(ctx, r.Slot.Account); e != nil {
		return out, e
	}
	if !preparing || !r.OwnsSlot {
		n, _ := evm.NewNonce(r.Slot.Nonce)
		physical, e := tx.Nonces().Slot(ctx, r.Slot.Account, n)
		if e != nil {
			return out, e
		}
		if physical.State != evm.NonceReserved || physical.Lease != r.Anchor || physical.Generation != r.Slot.Generation {
			return out, core.ErrVersionConflict
		}
	}
	if r.Plan.Header().Binding.BackendID == wallet.MPCBackendID {
		if !preparing || s.d.MPCVariantLimit == nil {
			return out, core.ErrAuthorizationDenied
		}
		out.MaxVariants, err = s.d.MPCVariantLimit(ctx, tx, r)
		return out, err
	}
	if r.Request.Body.Kind.UsesWalletPolicy() {
		return s.d.Policy.AssessReplacement(ctx, tx, r)
	}
	if r.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	now := s.d.Now()
	if !core.ValidTime(now) || now.Before(r.CreatedAt) || !now.Before(r.ValidUntil) {
		return out, core.ErrAuthorizationDenied
	}
	i, e := tx.Instances().Get(ctx, r.Ref.Wallet.InstanceID)
	if e != nil {
		return out, e
	}
	w, e := tx.Wallets().Get(ctx, r.Ref.Wallet)
	if e != nil {
		return out, e
	}
	if i.NodeRole != core.RoleLocal || i.Environment != r.Ref.Environment || w.Mode != core.WalletLocalHD || w.State != core.WalletActive && !(r.Request.Proof.Owner != nil && w.State == core.WalletLocked) {
		return out, core.ErrAuthorizationDenied
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, r.Ref.Wallet.InstanceID)
	if e != nil || uint64(owner.Ref.CredentialVersion) != i.OwnerPublicKeyVersion {
		return out, core.ErrAuthorizationDenied
	}
	grant, e := tx.Replacements().Grant(ctx, r.Ref.Wallet, r.Request.Body.GrantID)
	if e != nil {
		return out, e
	}
	g := grant.Body
	if grant.Hash != r.Request.Body.GrantHash || g.Kind != r.Request.Body.Kind || g.Source != r.Request.Body.Source || g.SourcePlanHash != r.Request.Body.SourcePlanHash || g.Generation != r.Request.Body.Generation || grant.Proof.Message.Header.CredentialVersion != core.StateVersion(owner.Ref.CredentialVersion) || now.UnixMilli() >= int64(g.ExpiresAt) || r.ValidUntil.UnixMilli() > int64(g.ExpiresAt) {
		return out, core.ErrAuthorizationDenied
	}
	out.WalletVersion = w.Version
	out.OwnerVersion = core.StateVersion(owner.Ref.CredentialVersion)
	out.NativeMetadata = g.NativeMetadata
	out.MaxVariants = model.HardMaxVariants
	h := r.Request.Proof.Header()
	if g.Agent == nil {
		if r.Request.Proof.Owner == nil || h.KeyID != owner.Key.KeyID || h.CredentialVersion != core.StateVersion(owner.Ref.CredentialVersion) {
			return model.Assessment{}, core.ErrAuthorizationDenied
		}
	} else {
		if r.Request.Proof.Agent == nil || r.Request.Proof.Agent.Message.AgentID != g.Agent.Credential.AgentID || h.KeyID != g.Agent.KeyID || h.CredentialVersion != core.StateVersion(g.Agent.Credential.CredentialVersion) {
			return model.Assessment{}, core.ErrScopeMismatch
		}
		a, e := tx.Identity().GetAgent(ctx, g.Agent.Credential)
		if e != nil {
			return model.Assessment{}, e
		}
		latest, e := tx.Identity().GetLatestAgentBinding(ctx, r.Ref.Wallet)
		if e != nil || latest.Ref != a.Ref || a.Status != identity.CredentialActive || a.BindingVersion != g.Agent.BindingVersion || !slices.Contains(a.Scopes, string(identity.ActionNonceRepairPrepare)) || !slices.Contains(a.Scopes, string(identity.ActionTransactionConfirm)) {
			return model.Assessment{}, core.ErrAuthorizationDenied
		}
		out.AgentVersion = a.Version
	}
	parent, anchor, slot, e := s.origin(ctx, tx, g.Source)
	if e != nil {
		return model.Assessment{}, e
	}
	hash, e := s.d.Plans.HashPlan(parent)
	if e != nil || hash != g.SourcePlanHash || slot.Generation != g.Generation || slot.Account != r.Slot.Account || slot.Nonce != r.Slot.Nonce {
		return model.Assessment{}, core.ErrScopeMismatch
	}
	if e = model.VerifyPlan(parent, r.Plan, g.Kind); e != nil {
		return model.Assessment{}, e
	}
	source, e := tx.Addresses().Get(ctx, r.Request.Body.Intent.Scope().From)
	if e != nil || source.PlanBinding() != r.Plan.Header().Binding {
		return model.Assessment{}, core.ErrScopeMismatch
	}
	if r.Request.Body.Intent.OperationKind() != evm.NativeTransfer {
		return model.Assessment{}, core.ErrAuthorizationDenied
	}
	intent, _ := r.Request.Body.Intent.Native()
	if e = s.d.Native.Verify(ctx, evm.NativeTransferPreparation{Intent: intent, Source: source, Capabilities: s.d.Capabilities, Parameters: r.Plan.Parameters()}, r.Plan); e != nil {
		return model.Assessment{}, e
	}
	params := r.Plan.Parameters()
	gas, _ := params.GasLimit.Uint64()
	maxGas, _ := g.Fees.MaxGasLimit.Uint64()
	if gas > maxGas || quota.Compare(params.MaxFeePerGas, g.Fees.MaxFeePerGas) > 0 || quota.Compare(params.MaxPriorityFeePerGas, g.Fees.MaxPriorityFeePerGas) > 0 {
		return model.Assessment{}, core.ErrAuthorizationDenied
	}
	cost, e := g.FeeReservation(r.Plan, params.Quote)
	if e != nil {
		return model.Assessment{}, e
	}
	out.Usage = evm.PolicyUsage{FeeContract: params.FeeContract, Operation: evm.NativeTransfer, Accounting: evm.TransferAccounting, NativeMetadata: g.NativeMetadata, NativeValue: quota.Zero(), MaximumGasCost: cost}
	n, _ := evm.NewNonce(slot.Nonce)
	physical, e := tx.Nonces().Slot(ctx, slot.Account, n)
	if e != nil {
		return model.Assessment{}, e
	}
	if preparing && r.OwnsSlot {
		if physical.State != evm.NonceReusable || physical.Lease != anchor || physical.Generation+1 != r.Slot.Generation {
			return model.Assessment{}, core.ErrVersionConflict
		}
	} else if physical.State != evm.NonceReserved || physical.Lease != r.Anchor || physical.Generation != r.Slot.Generation {
		return model.Assessment{}, core.ErrVersionConflict
	}
	p, e := tx.Policies().GetCurrent(ctx, r.Ref.Wallet)
	if e == nil {
		out.Policy = p.Head()
	} else if !errors.Is(e, core.ErrNotFound) {
		return model.Assessment{}, e
	}
	// A narrow Owner grant supplies repair authority even if the ordinary policy
	// is paused or its Agent was revoked; it never supplies arbitrary transfer.
	return out, nil
}
func (s *Service) entry(r model.Record, a model.Assessment, now time.Time) (quota.Entry, error) {
	until := r.ValidUntil
	if limit := now.Add(5 * time.Minute); limit.Before(until) {
		until = limit
	}
	if r.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1 {
		if expiry := r.Plan.Parameters().Quote.ExpiresAt(); expiry.Before(until) {
			until = expiry
		}
	}
	entry := quota.Entry{Ref: r.Ref, ID: r.Ref.RequestID, Plan: job.PlanCommitment{Binding: r.Plan.Header().Binding, SchemaVersion: r.Plan.Header().PlanVersion, Hash: r.PlanHash}, PolicyVersion: a.Policy.Version, PolicyHash: a.Policy.Hash, ProofHash: r.ConfirmationHash, EVM: a.Usage.Clone(), Slot: r.Slot, State: quota.Reserved, Version: 1, CreatedAt: now, UpdatedAt: now, ValidUntil: until}
	if r.Request.Body.Kind.UsesWalletPolicy() {
		entry.Source = quota.SourceVariant
	} else {
		entry.Source = quota.SourceRepairAgent
		if r.Request.Proof.Owner != nil {
			entry.Source = quota.SourceRepairOwner
		}
		h := r.Request.Body.GrantHash
		entry.GrantHash = &h
	}
	return entry, entry.Validate()
}
