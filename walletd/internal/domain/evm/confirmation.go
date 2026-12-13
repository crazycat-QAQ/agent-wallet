package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const ConfirmBodyType identity.BodyType = "transaction.confirm.v1"

// The complete canonical Plan is signed with its original server Job identity,
// nonce generation and business deadline. No client-selected revisions exist.
type ConfirmBody struct {
	Ref             tx.JobRef
	Plan            TransactionPlan
	NonceGeneration core.StateVersion
	JobVersion      core.StateVersion
	ValidUntil      time.Time
}

func (b ConfirmBody) Validate() error {
	if b.Ref.Validate() != nil || b.Plan.ValidateStructure() != nil || b.Plan.Header().Binding.Wallet != b.Ref.Wallet || b.NonceGeneration == 0 || uint64(b.NonceGeneration) > core.MaxVersion || b.JobVersion != 2 || !b.ValidUntil.IsZero() && !core.ValidTime(b.ValidUntil) {
		return core.ErrInvalidArgument
	}
	return nil
}

type ConfirmRequest struct {
	Body  ConfirmBody
	Proof identity.SignedAgentRequest
}

func (q ConfirmRequest) Validate() error {
	if q.Body.Validate() != nil || q.Proof.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type ConfirmationEvent struct {
	ID         string
	Ref        tx.JobRef
	PlanHash   chain.PlanHash
	ProofHash  [32]byte
	JobVersion core.StateVersion
	CreatedAt  time.Time
}

func (e ConfirmationEvent) Validate() error {
	if !core.ValidToken(e.ID, core.MaxIdentifierBytes) || e.Ref.Validate() != nil || e.PlanHash == (chain.PlanHash{}) || e.ProofHash == [32]byte{} || e.JobVersion != 3 || !core.ValidTime(e.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Immutable original confirmation, independent of subsequent current Job state.
type ConfirmationRecord struct {
	Request   ConfirmRequest
	Job       tx.Job
	Operation core.OperationRef
	Event     ConfirmationEvent
}

func (r ConfirmationRecord) Validate() error {
	j, p := r.Job, r.Request.Proof.Message
	if r.Request.Validate() != nil || j.Validate() != nil || j.State != tx.AgentConfirmed || j.PlanState != tx.PlanConfirmed || j.Version != 3 || r.Event.Validate() != nil || r.Operation.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if j.Ref != r.Request.Body.Ref || j.Binding != r.Request.Body.Plan.Header().Binding || r.Event.Ref != j.Ref || r.Event.PlanHash != j.Plan.Hash || r.Event.ProofHash != j.ConfirmationProofHash || !r.Event.CreatedAt.Equal(j.UpdatedAt) || p.Header.BodyType != ConfirmBodyType || p.Header.Environment != j.Ref.Environment || p.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}) || p.AgentID != j.Agent.Credential.AgentID || p.Header.KeyID != j.Agent.KeyID || identity.CredentialVersion(p.Header.CredentialVersion) != j.Agent.Credential.CredentialVersion || r.Operation.Scope != (core.OperationScope{InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}) {
		return core.ErrScopeMismatch
	}
	return nil
}

type ConfirmationReceipt struct {
	Ref             tx.JobRef
	PlanHash        chain.PlanHash
	NonceGeneration core.StateVersion
	JobVersion      core.StateVersion
	ProofHash       [32]byte
	EventID         string
	Operation       core.OperationRef
	ConfirmedAt     time.Time
}

func (r ConfirmationRecord) Receipt() ConfirmationReceipt {
	return ConfirmationReceipt{r.Job.Ref, r.Job.Plan.Hash, r.Request.Body.NonceGeneration, r.Job.Version, r.Job.ConfirmationProofHash, r.Event.ID, r.Operation, r.Job.UpdatedAt}
}

// Receipt is stable; Job is always read from current state after known COMMIT.
type ConfirmationOutcome struct {
	Variant            *VariantOutcome
	AuthorizationState string
	Receipt            ConfirmationReceipt
	Job                tx.Job
}
