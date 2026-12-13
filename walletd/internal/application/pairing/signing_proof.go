package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Encoded originals are forwarded byte for byte; B has its own decoder and keys.
type SigningProof struct {
	Variant                                              *variantProof    `json:"variant,omitempty"`
	ObservationStart                                     uint64           `json:"observation_start,omitempty"`
	Recipient                                            *resultRecipient `json:"recipient,omitempty"`
	Intent, IntentProof, Confirmation, ConfirmationProof []byte
	Config                                               identity.MessageDigest
	Policy                                               policy.ManifestHash
	Binding                                              core.StateVersion
}

func staticUsage(f policy.ManifestFields, p evm.TransactionPlan) (evm.PolicyUsage, error) {
	return usageWithQuote(f, p, nil, false)
}

// CheckAsyncPlan applies the same local policy preflight used by the signing
// worker. B still checks its own policy, fee quote and live quota before signing.
func (s *Sessions) CheckAsyncPlan(ctx context.Context, tx storage.TxPorts, ref core.WalletRef, plan evm.TransactionPlan) error {
	fields, _, err := s.walletPolicy(ctx, tx, ref)
	if err != nil {
		return err
	}
	_, err = staticUsage(fields, plan)
	return err
}
func usageWithQuote(f policy.ManifestFields, p evm.TransactionPlan, quote *evm.FeeQuote, ownCancel bool) (evm.PolicyUsage, error) {
	for _, rule := range f.Rules.EVM {
		if rule.Selection != p.Header().Binding.Selection {
			continue
		}
		var decision evm.PolicyRuleEvaluation
		var err error
		if ownCancel {
			observation := p.Parameters().Quote
			if quote != nil {
				observation = *quote
			}
			decision, err = evm.EvaluateOwnCancellation(rule, p, observation, quote != nil)
		} else if quote == nil {
			decision, err = evm.PreflightMPCPolicy(rule, p)
		} else {
			decision, err = evm.EvaluatePolicyWithQuote(rule, p, *quote)
		}
		if err != nil {
			return evm.PolicyUsage{}, err
		}
		if decision.Reason == evm.RulesPassed {
			return decision.Usage, nil
		}
		break
	}
	return evm.PolicyUsage{}, core.ErrAuthorizationDenied
}

func (s *Sessions) localSigningProof(c context.Context, tx storage.TxPorts, ref job.JobRef) (out SigningProof, err error) {
	if s.d.Role != core.RoleLocal {
		return out, core.ErrScopeMismatch
	}
	rec, mat, err := s.currentSource(c, tx, ref.Wallet)
	if err != nil {
		return out, err
	}
	verified, err := s.signingPolicyForSource(c, tx, ref.Wallet, mat.Config, &rec)
	if err != nil {
		return out, err
	}
	records, err := tx.Transactions().ConfirmedPlan(c, ref)
	if errors.Is(err, core.ErrNotFound) {
		// Only a missing ordinary job permits resolving a replacement.
		if _, jobErr := tx.Transactions().GetJob(c, ref); !errors.Is(jobErr, core.ErrNotFound) {
			if jobErr != nil {
				return out, jobErr
			}
			return out, err
		}
		r, e := tx.Replacements().Get(c, ref)
		if e != nil {
			return out, e
		}
		if r.Ref != ref {
			return out, core.ErrScopeMismatch
		}
		return s.localVariantProof(c, tx, r, verified, mat.Config, rec.Descriptor.Scope.WalletBindingVersion)
	}
	if err != nil {
		return out, err
	}
	f := verified.fields
	current, p, v := records.Current, records.Prepared, records.Confirmation
	// A reader may publish the already-sealed result while the same handler is
	// finishing. Verify its immutable checkpoint before reusing the original proof.
	if current.State == job.Signed {
		cp, e := tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if e != nil {
			return out, e
		}
		if cp.SignatureHash != current.Result.Hash || cp.LogicalKey != current.Result.ID || cp.PlanHash != [32]byte(v.Job.Plan.Hash) || current.Plan != v.Job.Plan || current.Agent != v.Job.Agent || current.ConfirmationProofHash != v.Job.ConfirmationProofHash {
			return out, core.ErrScopeMismatch
		}
		current = v.Job
	}
	if current != v.Job || current.State != job.AgentConfirmed || current.Plan != p.Job.Plan || current.Binding.KeyRef != f.Scope.KeyRef || current.Agent.BindingVersion != f.Agent.BindingVersion || current.Agent.KeyID != f.Agent.Key.KeyID || current.Agent.Credential.AgentID != f.Agent.AgentID || current.Agent.Credential.CredentialVersion != f.Agent.CredentialVersion || !s.d.Now().Before(v.Request.Body.ValidUntil) {
		return out, core.ErrScopeMismatch
	}
	if _, err = staticUsage(f, v.Request.Body.Plan); err != nil {
		return out, err
	}
	manifest, err := policy.NewManifest(f)
	if err != nil {
		return out, err
	}
	out.Policy, err = s.d.Policies.HashManifest(manifest)
	if err != nil {
		return out, err
	}
	out.Config = mat.Config
	out.Binding = rec.Descriptor.Scope.WalletBindingVersion
	l, err := tx.Nonces().Get(c, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if err != nil {
		return out, err
	}
	out.ObservationStart = l.ObservedBlock.Number
	out.Intent, err = s.d.Intents.EncodeIntent(p.Intent)
	if err != nil {
		return out, err
	}
	out.IntentProof, err = s.d.Identity.EncodeSignedAgentRequest(p.Proof)
	if err != nil {
		return out, err
	}
	out.Confirmation, err = s.d.Confirmations.EncodeConfirmation(v.Request.Body)
	if err != nil {
		return out, err
	}
	out.ConfirmationProof, err = s.d.Identity.EncodeSignedAgentRequest(v.Request.Proof)
	if err == nil && identity.ProofDigest(identity.DomainAgentRequest, out.ConfirmationProof) != current.ConfirmationProofHash {
		return SigningProof{}, core.ErrStorageFailure
	}
	if err != nil {
		return
	}
	renewal, e := tx.Peering().Get(c, s.d.Instance, peering.PaymentRecovery, peering.PaymentRecoveryID(ref.Wallet, ref.RequestID))
	if errors.Is(e, core.ErrNotFound) {
		return out, nil
	}
	if e != nil {
		return out, e
	}
	var evidence peering.PaymentRecoveryEvidence
	if renewal.Body.State != "RENEWED" || json.Unmarshal(renewal.Body.Payload, &evidence) != nil || evidence.Wallet != ref.Wallet.WalletID || evidence.Plan != [32]byte(current.Plan.Hash) || len(evidence.Receipt) == 0 {
		return out, core.ErrInvalidTransition
	}
	renewed, e := s.d.Identity.DecodeSignedAgentRequest(evidence.Proof)
	if e != nil || renewed.Message.Header != v.Request.Proof.Message.Header || renewed.Message.AgentID != v.Request.Proof.Message.AgentID {
		return out, core.ErrScopeMismatch
	}
	if e = s.d.Signatures.VerifyAgentRequest(c, f.Agent.Key.PublicKey, renewed); e != nil {
		return out, e
	}
	out.ConfirmationProof = evidence.Proof
	return
}
