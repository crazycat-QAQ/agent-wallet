package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

type variantProof struct{ Body, Grant, Owner []byte }
type variantOrigin struct {
	Parent    string
	Kind      variant.Kind
	GrantHash [32]byte
}

func (s *Sessions) MPCVariantLimit(c context.Context, tx storage.TxPorts, r variant.Record) (uint64, error) {
	f, _, e := s.walletPolicy(c, tx, r.Ref.Wallet)
	if e != nil {
		return 0, e
	}
	return variantLimit(f, r)
}

func variantLimit(f policy.ManifestFields, r variant.Record) (uint64, error) {
	p := r.Request.Proof.Agent
	action, e := variant.PrepareAction(r.Request.Body.Kind, identity.PrincipalAgent)
	if e != nil || p == nil || r.Request.Body.Kind == variant.Fill || p.Message.AgentID != f.Agent.AgentID || p.Message.Header.KeyID != f.Agent.Key.KeyID || !slices.Contains(f.Agent.Scopes, string(action)) {
		return 0, core.ErrAuthorizationDenied
	}
	for _, rule := range f.Rules.EVM {
		if rule.Selection == r.Plan.Header().Binding.Selection {
			if r.Request.Body.Kind.UsesWalletPolicy() {
				if _, e = usageWithQuote(f, r.Plan, nil, r.Request.Body.Kind == variant.CancelOwn); e != nil {
					return 0, e
				}
			}
			return rule.MaxVariantsPerNonce, nil
		}
	}
	return 0, core.ErrAuthorizationDenied
}

func (s *Sessions) localVariantProof(c context.Context, tx storage.TxPorts, r variant.Record, verified verifiedWalletPolicy, config identity.MessageDigest, binding core.StateVersion) (out SigningProof, err error) {
	now := s.d.Now()
	if r.Confirmation == nil || r.Confirmation.Agent == nil || r.Request.Proof.Agent == nil || r.State == variant.Aborted || !now.Before(r.ValidUntil) || !verified.currentAt(identity.MessageTime(now.UnixMilli())) {
		return out, core.ErrAuthorizationDenied
	}
	f := verified.fields
	if _, e := variantLimit(f, r); e != nil {
		return out, e
	}
	m, e := policy.NewManifest(f)
	if e != nil {
		return out, e
	}
	out.Policy, e = s.d.Policies.HashManifest(m)
	if e != nil {
		return out, e
	}
	out.Config = config
	out.Binding = binding
	l, e := tx.Nonces().Get(c, r.Anchor)
	if e != nil {
		return out, e
	}
	out.ObservationStart = l.ObservedBlock.Number
	v := &variantProof{}
	out.Variant = v
	if v.Body, e = s.d.Replacements.EncodeReplacement(r.Request.Body); e != nil {
		return out, e
	}
	if r.Request.Body.Kind == variant.Cancel {
		grant, e := tx.Replacements().Grant(c, r.Ref.Wallet, r.Request.Body.GrantID)
		if e != nil {
			return out, e
		}
		if v.Grant, e = s.d.Replacements.EncodeGrant(grant.Body); e != nil {
			return out, e
		}
		if v.Owner, e = s.d.Identity.EncodeSignedOwnerCommand(grant.Proof); e != nil {
			return out, e
		}
	}
	if out.Intent, e = s.d.Intents.EncodeIntent(r.Request.Body.Intent); e != nil {
		return out, e
	}
	if out.IntentProof, e = s.d.Identity.EncodeSignedAgentRequest(*r.Request.Proof.Agent); e != nil {
		return out, e
	}
	if out.Confirmation, e = s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil}); e != nil {
		return out, e
	}
	out.ConfirmationProof, e = s.d.Identity.EncodeSignedAgentRequest(*r.Confirmation.Agent)
	return out, e
}

func (s *Sessions) variantUsage(f policy.ManifestFields, plan evm.TransactionPlan, v *variantProof, quote *evm.FeeQuote) (evm.PolicyUsage, error) {
	if v == nil {
		return usageWithQuote(f, plan, quote, false)
	}
	if len(v.Grant) == 0 {
		body, err := s.d.Replacements.DecodeReplacement(v.Body)
		if err != nil {
			return evm.PolicyUsage{}, err
		}
		if !body.Kind.UsesWalletPolicy() {
			return evm.PolicyUsage{}, core.ErrAuthorizationDenied
		}
		return usageWithQuote(f, plan, quote, body.Kind == variant.CancelOwn)
	}
	grant, e := s.d.Replacements.DecodeGrant(v.Grant)
	if e != nil {
		return evm.PolicyUsage{}, e
	}
	p := plan.Parameters()
	observation := p.Quote
	if quote != nil {
		observation = *quote
	}
	fee, e := grant.FeeReservation(plan, observation)
	if e != nil {
		return evm.PolicyUsage{}, e
	}
	return evm.PolicyUsage{FeeContract: p.FeeContract, Operation: evm.NativeTransfer, Accounting: evm.TransferAccounting, NativeMetadata: grant.NativeMetadata, NativeValue: quota.Zero(), MaximumGasCost: fee}, nil
}

func (s *Sessions) checkVariant(c context.Context, spend *spendTx, f policy.ManifestFields, v spendCheck, entry quota.Entry) (*variantOrigin, error) {
	tx := spend.tx
	wire := v.wire.Variant
	if wire == nil {
		return nil, nil
	}
	b, e := s.d.Replacements.DecodeReplacement(wire.Body)
	if e != nil {
		return nil, e
	}
	src := b.Source
	src.Wallet.InstanceID = s.d.Instance
	p, e := tx.Quota().MPCPlan(c, src)
	if e != nil {
		return nil, e
	}
	old, e := tx.Quota().Get(c, src)
	if e != nil {
		return nil, e
	}
	if b.Source.Environment != entry.Ref.Environment || b.Source.Wallet != v.body.Ref.Wallet || old.State != quota.Exposed || old.Slot != entry.Slot || old.Plan.Hash != b.SourcePlanHash || b.Generation != old.Slot.Generation || b.Kind == variant.Fill || variant.VerifyPlan(p.Plan, v.body.Plan, b.Kind) != nil {
		return nil, core.ErrAuthorizationDenied
	}
	source, e := s.d.Intents.EncodeIntent(b.Intent)
	if e != nil || !bytes.Equal(source, v.wire.Intent) {
		return nil, core.ErrScopeMismatch
	}
	grant := &variantOrigin{Parent: b.Source.RequestID, Kind: b.Kind, GrantHash: b.GrantHash}
	action, e := variant.PrepareAction(b.Kind, identity.PrincipalAgent)
	if e != nil || !slices.Contains(f.Agent.Scopes, string(action)) {
		return nil, core.ErrAuthorizationDenied
	}
	original, e := tx.Peering().Get(c, s.d.Instance, peering.SpendAuthorization, src.RequestID)
	if e != nil {
		return nil, e
	}
	var g SignAuthorization
	if json.Unmarshal(original.Body.Payload, &g) != nil || g.Agent.AgentID != f.Agent.AgentID || g.Agent.Key != f.Agent.Key || g.Agent.BindingVersion != f.Agent.BindingVersion {
		return nil, core.ErrScopeMismatch
	}
	if b.Kind == variant.CancelOwn {
		// Check the complete ancestry against B's own recorded authorizations.
		for depth := 0; ; depth++ {
			if g.Agent.CredentialVersion != f.Agent.CredentialVersion || g.Agent.AgentID != f.Agent.AgentID || g.Agent.Key != f.Agent.Key || g.Agent.BindingVersion != f.Agent.BindingVersion {
				return nil, core.ErrScopeMismatch
			}
			if g.Variant == nil {
				break
			}
			if depth >= variant.HardMaxVariants {
				return nil, core.ErrScopeMismatch
			}
			parent, err := tx.Peering().Get(c, s.d.Instance, peering.SpendAuthorization, g.Variant.Parent)
			if err != nil {
				return nil, err
			}
			g = SignAuthorization{}
			if json.Unmarshal(parent.Body.Payload, &g) != nil {
				return nil, core.ErrStorageFailure
			}
		}
	}
	if b.Kind.UsesWalletPolicy() {
		if len(wire.Grant) != 0 || len(wire.Owner) != 0 {
			return nil, core.ErrScopeMismatch
		}
		return grant, nil
	}
	repair, e := s.d.Replacements.DecodeGrant(wire.Grant)
	if e != nil {
		return nil, e
	}
	h, e := s.d.Replacements.HashGrant(repair)
	if e != nil || h != b.GrantHash || repair.GrantID != b.GrantID || repair.Source != b.Source || repair.SourcePlanHash != b.SourcePlanHash || repair.Generation != b.Generation || repair.Kind != variant.Cancel || repair.Agent == nil || repair.Agent.Credential.Wallet != b.Source.Wallet || repair.Agent.Credential.AgentID != f.Agent.AgentID || repair.Agent.Credential.CredentialVersion != f.Agent.CredentialVersion || repair.Agent.BindingVersion != f.Agent.BindingVersion || repair.Agent.KeyID != f.Agent.Key.KeyID || time.UnixMilli(int64(repair.ExpiresAt)).Before(entry.ValidUntil) {
		return nil, core.ErrAuthorizationDenied
	}
	owner, e := tx.Identity().GetActiveOwner(c, s.d.Instance)
	if e != nil {
		return nil, e
	}
	proof, e := s.d.Identity.DecodeSignedOwnerCommand(wire.Owner)
	if e != nil {
		return nil, e
	}
	hdr := proof.Message.Header
	perm, _ := identity.ActionNonceRepairGrant.Permission()
	if hdr.Domain != identity.DomainOwnerCommand || proof.Message.IssuedAt > identity.MessageTime(s.d.Now().Add(30*time.Second).UnixMilli()) || hdr.Environment != src.Environment || hdr.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Source.Wallet.InstanceID, WalletID: b.Source.Wallet.WalletID}) || hdr.BodyType != perm.BodyType || hdr.BodyHash != h || hdr.KeyID != owner.Key.KeyID || hdr.CredentialVersion != core.StateVersion(owner.Ref.CredentialVersion) || s.d.Signatures.VerifyOwnerCommand(c, owner.Key.PublicKey, proof) != nil {
		return nil, core.ErrAuthorizationDenied
	}
	fees := b.Intent.Fees()
	limit, _ := fees.MaxGasLimit.Uint64()
	maxGas, _ := repair.Fees.MaxGasLimit.Uint64()
	if limit > maxGas || quota.Compare(fees.MaxFeePerGas, repair.Fees.MaxFeePerGas) > 0 || quota.Compare(fees.MaxPriorityFeePerGas, repair.Fees.MaxPriorityFeePerGas) > 0 {
		return nil, quota.Insufficient
	}
	snapshot, e := verifiedQuota(c, tx, quota.ScopeOf(entry.Ref))
	if e != nil {
		return nil, e
	}
	used := entry.EVM.MaximumGasCost
	attempts := uint64(1)
	for _, other := range snapshot.Entries {
		if other.Ref == entry.Ref || other.Slot != entry.Slot {
			continue
		}
		receipt, e := tx.Peering().Get(c, s.d.Instance, peering.SpendAuthorization, other.Ref.RequestID)
		if e != nil {
			return nil, e
		}
		var auth SignAuthorization
		if json.Unmarshal(receipt.Body.Payload, &auth) != nil {
			return nil, core.ErrStorageFailure
		}
		if auth.Variant == nil || auth.Variant.GrantHash != h {
			continue
		}
		attempts++
		gas := quota.Zero()
		switch other.State {
		case quota.Reserved, quota.Exposed:
			gas = other.EVM.MaximumGasCost
		case quota.Settled:
			gas = other.Settlement.ActualGas
		}
		used, e = quota.Add(used, gas)
		if e != nil {
			return nil, e
		}
	}
	if attempts > repair.MaxVariants || (entry.EVM.FeeContract != evm.AdditiveEstimateV1 || v.quote != nil) && quota.Compare(used, repair.TotalGas) > 0 {
		return nil, quota.Insufficient
	}
	spend.grantQuota = &snapshot
	return grant, nil
}

func (s *Sessions) checkSlot(c context.Context, tx storage.TxPorts, snap quota.Snapshot, v SignAuthorization, rules policy.Rules) error {
	var active, attempts uint64
	for _, other := range snap.Entries {
		if other.Ref == v.Entry.Ref || other.Slot.Account != v.Entry.Slot.Account || other.Slot.Nonce != v.Entry.Slot.Nonce {
			continue
		}
		if other.State == quota.Settled {
			return core.ErrInvalidTransition
		}
		if other.State != quota.Released {
			active++
		}
		if other.Slot.Generation == v.Entry.Slot.Generation {
			attempts++
		}
	}
	if v.Variant == nil {
		if active != 0 {
			return core.ErrVersionConflict
		}
		return nil
	}
	for _, rule := range rules.EVM {
		if rule.Selection == v.Entry.Plan.Binding.Selection && active != 0 && attempts+1 <= rule.MaxVariantsPerNonce {
			return nil
		}
	}
	return quota.Insufficient
}
