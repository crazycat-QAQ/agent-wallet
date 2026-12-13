package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	q "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"time"
)

// Receipt payload of B's signed reservation. Entry uses the local ledger's
// wallet ref; the Agent's original A-scoped PlanHash remains unchanged.
type SignAuthorization struct {
	Quote           *evm.FeeQuote    `json:"policy_fee_quote,omitempty"`
	Variant         *variantOrigin   `json:"variant,omitempty"`
	Recipient       *resultRecipient `json:"recipient,omitempty"`
	Entry           q.Entry
	Config          identity.MessageDigest
	Binding         core.StateVersion
	Agent           policy.AgentBinding
	IntentProofHash [32]byte
}
type spendCheck struct {
	quote                        *evm.FeeQuote
	wire                         SigningProof
	body                         evm.ConfirmBody
	intent                       evm.TransactionIntent
	prepared, confirmed          identity.SignedAgentRequest
	intentHash, confirmationHash identity.MessageDigest
}

func (s *Sessions) decodeSpend(p peerPrincipal, request string, raw []byte) (v spendCheck, err error) {
	digest := sha256.Sum256(raw)
	if s.d.Role != core.RolePolicy || p.request.Body.Action != peering.SignReserve || !bytes.Equal(p.request.Body.Payload, digest[:]) || json.Unmarshal(raw, &v.wire) != nil {
		return v, core.ErrAuthenticationFailed
	}
	exact, e := json.Marshal(v.wire)
	if e != nil || !bytes.Equal(raw, exact) {
		return v, core.ErrInvalidMessageEncoding
	}
	v.body, err = s.d.Confirmations.DecodeConfirmation(v.wire.Confirmation)
	if err != nil {
		return
	}
	v.intent, err = s.d.Intents.DecodeIntent(v.wire.Intent)
	if err != nil {
		return
	}
	v.prepared, err = s.d.Identity.DecodeSignedAgentRequest(v.wire.IntentProof)
	if err != nil {
		return
	}
	v.confirmed, err = s.d.Identity.DecodeSignedAgentRequest(v.wire.ConfirmationProof)
	if err != nil {
		return
	}
	v.intentHash, err = s.d.Intents.HashIntent(v.intent)
	if err != nil {
		return
	}
	v.confirmationHash, err = s.d.Confirmations.HashConfirmation(v.body)
	if err != nil {
		return
	}
	ref := v.body.Ref
	if ref.Wallet != (core.WalletRef{InstanceID: p.remote.Instance, WalletID: p.request.Body.WalletID}) || ref.RequestID != request || ref.Environment != s.d.Environment || v.wire.Binding != p.request.Body.Version || v.intent.Scope().From.Wallet != ref.Wallet {
		return v, core.ErrScopeMismatch
	}
	return
}

// Recheck the current policy and both original signatures inside the reserve
// transaction, including exact message purpose, scope and credential generation.
func (s *Sessions) checkSpend(c context.Context, spend *spendTx, p peerPrincipal, v spendCheck) (SignAuthorization, policy.Rules, error) {
	tx := spend.tx
	var out SignAuthorization
	bad := func(e error) (SignAuthorization, policy.Rules, error) { return out, policy.Rules{}, e }
	if p.request.Proof.Message.Replay.Expiry <= identity.MessageTime(s.d.Now().UnixMilli()) {
		return bad(core.ErrAuthenticationExpired)
	}
	ref := job.JobRef{Environment: s.d.Environment, Wallet: core.WalletRef{InstanceID: s.d.Instance, WalletID: v.body.Ref.Wallet.WalletID}, RequestID: v.body.Ref.RequestID}
	if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
		return bad(e)
	}
	rec, mat, e := s.currentSource(c, tx, ref.Wallet)
	if e != nil {
		return bad(e)
	}
	fence, e := tx.Peering().Get(c, s.d.Instance, peering.PaymentRecovery, peering.PaymentRecoveryID(v.body.Ref.Wallet, ref.RequestID))
	if e == nil {
		var decision paymentDecision
		if fence.Body.State != "RENEWED" || json.Unmarshal(fence.Body.Payload, &decision) != nil || decision.Ref != v.body.Ref || decision.Proof != identity.ProofDigest(identity.DomainAgentRequest, v.wire.ConfirmationProof) {
			return bad(core.ErrInvalidTransition)
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return bad(e)
	}
	binding := v.body.Plan.Header().Binding
	if mat.Config != v.wire.Config || rec.Descriptor.Scope.WalletBindingVersion != v.wire.Binding || rec.Descriptor.Local.Device != p.remote || rec.Descriptor.Scope.KeyRef != binding.KeyRef || mat.Public.RootIdentityHash() != binding.RootIdentityHash || binding.BackendID != wallet.MPCBackendID || binding.DerivationScheme != evm.DerivationScheme {
		return bad(core.ErrScopeMismatch)
	}
	if v.wire.Recipient != nil {
		pin, err := s.signingPin(c, tx, rec.Descriptor)
		if err != nil {
			return bad(err)
		}
		if !v.wire.Recipient.matches(pin) {
			return bad(core.ErrScopeMismatch)
		}
	}
	// currentSource checked this wallet and generation in the same transaction.
	// Recheck the live lease, binding and signed policy against that record.
	verified, e := s.signingPolicyForSource(c, tx, ref.Wallet, mat.Config, &rec)
	if e != nil {
		return bad(e)
	}
	f := verified.fields
	m, e := policy.NewManifest(f)
	if e != nil {
		return bad(e)
	}
	ph, e := s.d.Policies.HashManifest(m)
	if e != nil || ph != v.wire.Policy {
		return bad(core.ErrVersionConflict)
	}
	now := s.d.Now().UTC()
	ms := identity.MessageTime(now.UnixMilli())
	verify := func(proof identity.SignedAgentRequest, typ identity.BodyType, digest identity.MessageDigest, live bool) error {
		msg := proof.Message
		h := msg.Header
		if h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: p.remote.Instance, WalletID: ref.Wallet.WalletID}) || h.Environment != ref.Environment || h.BodyType != typ || h.BodyHash != digest || h.KeyID != f.Agent.Key.KeyID || h.CredentialVersion != core.StateVersion(f.Agent.CredentialVersion) || msg.AgentID != f.Agent.AgentID || msg.Replay.IssuedAt > ms+30000 {
			return core.ErrAuthenticationFailed
		}
		if err := s.d.Signatures.VerifyAgentRequest(c, f.Agent.Key.PublicKey, proof); err != nil {
			return err
		}
		if live && ms >= msg.Replay.Expiry {
			s.warnExpiredConfirmation(ref.RequestID, msg.Replay.Expiry)
			return core.ErrAuthenticationFailed
		}
		return nil
	}
	prepareType := identity.BodyType(evm.PrepareBodyType)
	if v.wire.Variant != nil {
		b, e := s.d.Replacements.DecodeReplacement(v.wire.Variant.Body)
		if e != nil {
			return bad(e)
		}
		action, e := variant.PrepareAction(b.Kind, identity.PrincipalAgent)
		if e != nil {
			return bad(e)
		}
		perm, _ := action.Permission()
		prepareType = perm.BodyType
		hash, e := s.d.Replacements.HashReplacement(b)
		if e != nil {
			return bad(e)
		}
		v.intentHash = hash
	}
	if e = verify(v.prepared, prepareType, v.intentHash, false); e != nil {
		return bad(e)
	}
	if e = verify(v.confirmed, evm.ConfirmBodyType, v.confirmationHash, true); e != nil {
		return bad(e)
	}
	usage, e := s.variantUsage(f, v.body.Plan, v.wire.Variant, v.quote)
	if e != nil {
		return bad(e)
	}
	until := minTime(now.Add(5*time.Minute), v.body.ValidUntil, time.UnixMilli(int64(f.ExpiresAt)).UTC(), time.UnixMilli(int64(v.confirmed.Message.Replay.Expiry)).UTC())
	if v.quote != nil {
		until = minTime(until, v.quote.ExpiresAt())
	}
	if !until.After(now) {
		return bad(core.ErrAuthenticationExpired)
	}
	planHash, e := s.d.Plans.HashPlan(v.body.Plan)
	if e != nil {
		return bad(e)
	}
	binding.Wallet = ref.Wallet
	nonce, e := v.body.Plan.Parameters().Nonce.Uint64()
	if e != nil {
		return bad(e)
	}
	out = SignAuthorization{Quote: v.quote, Recipient: v.wire.Recipient,
		Config: v.wire.Config, Binding: v.wire.Binding, Agent: f.Agent,
		IntentProofHash: identity.ProofDigest(identity.DomainAgentRequest, v.wire.IntentProof),
		Entry: q.Entry{
			Ref: ref, ID: ref.RequestID, State: q.Reserved, Version: 1,
			Plan:          job.PlanCommitment{Binding: binding, SchemaVersion: evm.PlanVersion, Hash: planHash},
			PolicyVersion: f.PolicyVersion, PolicyHash: ph,
			ProofHash: identity.ProofDigest(identity.DomainAgentRequest, v.wire.ConfirmationProof), EVM: usage,
			Slot:      q.Slot{Account: evm.NonceAccount{InstanceID: s.d.Instance, Environment: s.d.Environment, Chain: binding.Selection.Chain, Address: v.body.Plan.Parameters().From}, Nonce: nonce, Generation: v.body.NonceGeneration},
			CreatedAt: now, UpdatedAt: now, ValidUntil: until,
		},
	}
	out.Variant, e = s.checkVariant(c, spend, f, v, out.Entry)
	if e != nil {
		return bad(e)
	}
	if e = out.Entry.Validate(); e != nil {
		return bad(e)
	}
	return out, f.Rules, nil
}
func minTime(t time.Time, rest ...time.Time) time.Time {
	for _, v := range rest {
		if v.Before(t) {
			t = v
		}
	}
	return t
}

func (s *Sessions) warnExpiredConfirmation(request string, expiry identity.MessageTime) {
	if s.d.Logger == nil {
		return
	}
	trace := op.RequestTraceID(request)
	s.warningMu.Lock()
	if trace != s.warningTrace || expiry != s.warningExpiry {
		s.warningTrace, s.warningExpiry, s.warningCount = trace, expiry, 0
	}
	s.warningCount++
	count := s.warningCount
	s.warningMu.Unlock()
	if count == 1 || count%10 == 0 {
		s.d.Logger.Warn("payment confirmation expired", "trace", trace, "role", s.d.Role, "stage", "peer_reserve", "confirmation_expires_at_ms", expiry, "attempt_count", count, "next_action", "check_original_request")
	}
}
