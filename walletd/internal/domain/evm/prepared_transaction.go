package evm

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const PrepareBodyType identity.BodyType = "transaction.prepare.v1"

// PrepareKey scopes business idempotency to the original Agent generation.
// The client envelope RequestID is distinct from the server's Job RequestID.
type PrepareKey struct {
	Environment       string
	Wallet            core.WalletRef
	AgentID           string
	CredentialVersion identity.CredentialVersion
	IdempotencyKey    string
}

func (k PrepareKey) Validate() error {
	if !core.ValidToken(k.Environment, core.MaxEnvironmentBytes) || k.Wallet.Validate() != nil || !core.ValidToken(k.AgentID, core.MaxIdentifierBytes) || !k.CredentialVersion.Valid() || !core.ValidToken(k.IdempotencyKey, core.MaxIdempotencyKeyBytes) {
		return core.ErrInvalidArgument
	}
	return nil
}

type PreparedRecord struct {
	ValidUntil      time.Time // Zero only for migrated legacy prepares without a configured deadline.
	NonceGeneration core.StateVersion
	Job             tx.Job // Immutable initial PREPARED response; current Job is stored separately.
	Intent          TransactionIntent
	Plan            TransactionPlan
	Proof           identity.SignedAgentRequest
	Operation       core.OperationRef
	Event           tx.PreparedEvent
}

func (r PreparedRecord) Key() PrepareKey {
	return PrepareKey{r.Job.Ref.Environment, r.Job.Ref.Wallet, r.Job.Agent.Credential.AgentID, r.Job.Agent.Credential.CredentialVersion, r.Proof.Message.Request.IdempotencyKey}
}
func (r PreparedRecord) Validate() error {
	j, p := r.Job, r.Proof.Message
	if !r.ValidUntil.IsZero() && (!core.ValidTime(r.ValidUntil) || !r.ValidUntil.After(j.UpdatedAt)) {
		return core.ErrInvalidArgument
	}
	if r.NonceGeneration == 0 || uint64(r.NonceGeneration) > core.MaxVersion || j.Validate() != nil || j.State != tx.Prepared || j.PlanState != tx.PlanPrepared || j.Version != 2 || r.Intent.Validate() != nil || r.Plan.ValidateStructure() != nil || r.Proof.Validate() != nil || r.Operation.Validate() != nil || r.Event.Validate() != nil || r.Key().Validate() != nil {
		return core.ErrInvalidArgument
	}
	if j.Ref.Wallet != r.Intent.Scope().From.Wallet || j.Binding.AddressID != r.Intent.Scope().From.AddressID || j.Binding.Selection != r.Intent.Scope().Selection || j.Binding != r.Plan.Header().Binding || j.Plan.Binding != j.Binding || j.Plan.SchemaVersion != r.Plan.Header().PlanVersion || r.Intent.OperationKind() != r.Plan.OperationKind() || j.IntentHash != [32]byte(p.Header.BodyHash) || p.Header.BodyType != PrepareBodyType || p.Header.Domain != identity.DomainAgentRequest || p.Header.Environment != j.Ref.Environment || p.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}) || p.AgentID != j.Agent.Credential.AgentID || p.Header.KeyID != j.Agent.KeyID || p.Header.CredentialVersion != core.StateVersion(j.Agent.Credential.CredentialVersion) || r.Operation.Scope != (core.OperationScope{InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}) || r.Event.Ref != j.Ref || r.Event.PlanHash != j.Plan.Hash || r.Event.JobVersion != j.Version || !r.Event.CreatedAt.Equal(j.UpdatedAt) {
		return core.ErrScopeMismatch
	}
	initial := j
	initial.State = tx.IntentReceived
	initial.PlanState = tx.PlanAbsent
	initial.Plan = tx.PlanCommitment{}
	initial.Version = 1
	initial.UpdatedAt = initial.CreatedAt
	if initial.ValidateCreate() != nil {
		return core.ErrInvalidArgument
	}
	return initial.ValidateUpdate(initial.Expected(), j, tx.Progress)
}

// PreparedReceipt is intentionally small: operation results do not duplicate a
// 64 KiB calldata Plan or breach the existing 64 KiB public-result limit.
type PreparedReceipt struct {
	Ref     tx.JobRef
	Plan    tx.PlanCommitment
	EventID string
}

func (r PreparedRecord) Receipt() PreparedReceipt {
	return PreparedReceipt{r.Job.Ref, r.Job.Plan, r.Event.ID}
}
