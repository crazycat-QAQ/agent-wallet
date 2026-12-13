package transaction

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// JobRef is the lifecycle identity, not a TxHash, MPC session or HTTP operation.
// Environment and complete wallet scope are explicit; empty never means all.
type JobRef struct {
	Environment string
	Wallet      core.WalletRef
	RequestID   string
}

func (r JobRef) Validate() error {
	if !core.ValidToken(r.Environment, core.MaxEnvironmentBytes) || r.Wallet.Validate() != nil || !core.ValidToken(r.RequestID, core.MaxIdentifierBytes) {
		return core.ErrInvalidArgument
	}
	return nil
}

// AgentBinding preserves the original authenticated generation. A new registry
// version cannot silently take ownership of an old Job or confirm its Plan.
type AgentBinding struct {
	Credential     identity.AgentCredentialRef
	BindingVersion core.StateVersion
	KeyID          identity.SigningKeyID
}

func (a AgentBinding) Validate() error {
	if a.Credential.Validate() != nil || a.BindingVersion == 0 || uint64(a.BindingVersion) > core.MaxVersion || a.KeyID == (identity.SigningKeyID{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

// PlanCommitment references the existing chain-specific immutable Plan. Version
// is that Plan's schema version, NOT permission to revise a Job's nonce/fees.
// Hash must be computed and rechecked with the selected typed PlanCodec; this
// pure model does not claim a caller-provided hash proves content or ownership.
type PlanCommitment struct {
	Binding       chain.PlanBinding
	SchemaVersion uint32
	Hash          chain.PlanHash
}

func (p PlanCommitment) Validate() error {
	if p.Binding.Validate() != nil || p.SchemaVersion == 0 || p.Hash == (chain.PlanHash{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

// SigningAttempt references authorization/reservation produced by future use
// cases. It neither asserts Gate commit nor contains an ExposureReceipt (which
// is only created by the final Gate). Once registered it cannot be replaced.
type SigningAttempt struct {
	ID                     string
	AuthorizationReceiptID string
	ReservationID          string
}

func (a SigningAttempt) Validate() error {
	for _, v := range []string{a.ID, a.AuthorizationReceiptID, a.ReservationID} {
		if !core.ValidToken(v, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
	}
	return nil
}

// SigningResult references a verified stored result; Hash commits that artifact,
// not an EVM TxHash. Raw signed bytes and private key material do not belong here.
type SigningResult struct {
	ID   string
	Hash [32]byte
}

func (r SigningResult) Validate() error {
	if !core.ValidToken(r.ID, core.MaxIdentifierBytes) || r.Hash == [32]byte{} {
		return core.ErrInvalidArgument
	}
	return nil
}

type Job struct {
	Ref                    JobRef
	Binding                chain.PlanBinding
	Agent                  AgentBinding
	IntentHash             [32]byte
	State                  JobState
	PlanState              PlanState
	Plan                   PlanCommitment
	ConfirmationProofHash  [32]byte
	Attempt                SigningAttempt
	Result                 SigningResult
	ResolutionEvidenceHash [32]byte
	core.RecordVersion
}

func (j Job) Validate() error {
	if j.Ref.Validate() != nil || j.Binding.Validate() != nil || j.Agent.Validate() != nil || j.IntentHash == [32]byte{} || !j.State.Valid() || !j.PlanState.Valid() || j.RecordVersion.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if j.Ref.Wallet != j.Binding.Wallet || j.Ref.Wallet != j.Agent.Credential.Wallet {
		return core.ErrScopeMismatch
	}
	hasPlan := j.Plan != (PlanCommitment{})
	confirmed := j.ConfirmationProofHash != [32]byte{}
	attempting := j.Attempt != (SigningAttempt{})
	result := j.Result != (SigningResult{})
	if hasPlan && j.Plan.Validate() != nil || attempting && j.Attempt.Validate() != nil || result && j.Result.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if hasPlan && j.Plan.Binding != j.Binding {
		return core.ErrScopeMismatch
	}
	if confirmed && !hasPlan || attempting && !confirmed || result && !attempting {
		return core.ErrInvalidArgument
	}
	switch j.State {
	case IntentReceived:
		if hasPlan || j.PlanState != PlanAbsent || confirmed || attempting || result {
			return core.ErrInvalidArgument
		}
	case Prepared:
		if !hasPlan || j.PlanState != PlanPrepared || confirmed || attempting || result {
			return core.ErrInvalidArgument
		}
	case AgentConfirmed:
		if !confirmed || j.PlanState != PlanConfirmed || attempting || result {
			return core.ErrInvalidArgument
		}
	case SigningPending, SignatureUnknown, RecoveryRequired:
		if !attempting || j.PlanState != PlanConfirmed || result {
			return core.ErrInvalidArgument
		}
	case Signed:
		if !result || j.PlanState != PlanConfirmed {
			return core.ErrInvalidArgument
		}
	case Rejected, Cancelled, Expired:
		if attempting || result || hasPlan && j.PlanState != PlanInvalidated || !hasPlan && j.PlanState != PlanAbsent {
			return core.ErrInvalidArgument
		}
	}
	if j.ResolutionEvidenceHash != [32]byte{} && j.State != Signed {
		return core.ErrInvalidArgument
	}
	return nil
}

func (j Job) ValidateCreate() error {
	if err := j.Validate(); err != nil {
		return err
	}
	if j.State != IntentReceived {
		return core.ErrInvalidTransition
	}
	return j.RecordVersion.ValidateCreate()
}

// Expected is the complete state/version CAS predicate. Persistence must check
// it atomically on the stored row; validating a detached copy is NOT a CAS.
type Expected struct {
	State     JobState
	PlanState PlanState
	Version   core.StateVersion
}

func (j Job) Expected() Expected { return Expected{j.State, j.PlanState, j.Version} }

// ValidateUpdate does not execute, authenticate, sign, settle or persist. Exact
// retries read the original committed outcome; they are not self transitions.
func (j Job) ValidateUpdate(expected Expected, next Job, kind TransitionKind) error {
	if err := j.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if !expected.State.Valid() || !expected.PlanState.Valid() {
		return core.ErrInvalidArgument
	}
	if j.Ref != next.Ref || j.Binding != next.Binding || j.Agent != next.Agent || j.IntentHash != next.IntentHash {
		return core.ErrImmutableField
	}
	if expected.State != j.State || expected.PlanState != j.PlanState {
		return core.ErrVersionConflict
	}
	if err := j.RecordVersion.ValidateUpdate(expected.Version, next.RecordVersion); err != nil {
		return err
	}
	if err := CheckTransition(j.State, next.State, kind); err != nil {
		return err
	}
	if err := CheckPlanTransition(j.PlanState, next.PlanState); err != nil {
		return err
	}
	// Bind once on Prepare. Afterward every field of the original commitment,
	// including schema version, full chain/key/address scope and hash is fixed.
	if j.State != IntentReceived || next.State != Prepared {
		if next.Plan != j.Plan {
			return core.ErrImmutableField
		}
	}
	if next.ConfirmationProofHash != j.ConfirmationProofHash && !(j.State == Prepared && next.State == AgentConfirmed) {
		return core.ErrImmutableField
	}
	if next.Attempt != j.Attempt && !(j.State == AgentConfirmed && next.State == SigningPending) {
		return core.ErrImmutableField
	}
	if next.Result != j.Result && next.State != Signed {
		return core.ErrImmutableField
	}
	if kind == Reconcile {
		if next.ResolutionEvidenceHash == [32]byte{} {
			return core.ErrInvalidArgument
		}
	} else if next.ResolutionEvidenceHash != j.ResolutionEvidenceHash {
		return core.ErrImmutableField
	}
	return nil
}
