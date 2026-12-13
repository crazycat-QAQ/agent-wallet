package policy

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

type DecisionOutcome string

const StaticRulesPassed DecisionOutcome = "STATIC_RULES_PASSED"
const PolicyDenied DecisionOutcome = "DENIED"

type DecisionReason string

const (
	DecisionPassed           DecisionReason = "RULES_PASSED"
	MissingPolicy            DecisionReason = "POLICY_MISSING"
	PolicyNotStarted         DecisionReason = "POLICY_NOT_YET_VALID"
	PolicyExpired            DecisionReason = "POLICY_EXPIRED"
	AgentInactive            DecisionReason = "AGENT_INACTIVE"
	AgentMismatch            DecisionReason = "AGENT_BINDING_MISMATCH"
	WalletInactive           DecisionReason = "WALLET_NOT_ACTIVE"
	JobNotReady              DecisionReason = "JOB_NOT_AGENT_CONFIRMED"
	PlanExpired              DecisionReason = "PLAN_EXPIRED"
	NonceMismatch            DecisionReason = "NONCE_BINDING_MISMATCH"
	TransactionCountDisabled DecisionReason = "TRANSACTION_COUNT_DISABLED"
	RequestRateDisabled      DecisionReason = "REQUEST_RATE_DISABLED"
	ChainDenied              DecisionReason = "CHAIN_NOT_ALLOWED"
	EVMRuleDenied            DecisionReason = "EVM_RULE_DENIED"
)

func (r DecisionReason) Valid() bool {
	switch r {
	case DecisionPassed, MissingPolicy, PolicyNotStarted, PolicyExpired, AgentInactive, AgentMismatch, WalletInactive, JobNotReady, PlanExpired, NonceMismatch, TransactionCountDisabled, RequestRateDisabled, ChainDenied, EVMRuleDenied:
		return true
	}
	return false
}

type EvaluationPolicy struct {
	Head       Head
	RulesHash  RulesHash
	Activation core.OperationRef
}

// EVM-specific lease snapshots remain in an explicit EVM branch. Evaluation is
// an unsigned point-in-time result, NOT an AuthorizationReceipt or Gate permit.
type Decision struct {
	Target                tx.JobRef
	Plan                  tx.PlanCommitment
	JobVersion            core.StateVersion
	AttemptID             string
	ConfirmationProofHash [32]byte
	Agent                 tx.AgentBinding
	AgentRecordVersion    core.StateVersion
	WalletVersion         core.StateVersion
	Policy                EvaluationPolicy
	Outcome               DecisionOutcome
	Reason                DecisionReason
	EVM                   evm.PolicyAssessment
	EvaluatedAt           time.Time
}

func (d Decision) Clone() Decision { d.EVM.Rules.Usage = d.EVM.Rules.Usage.Clone(); return d }
func (d Decision) Validate() error {
	if d.Target.Validate() != nil || d.Plan.Validate() != nil || d.JobVersion < 2 || uint64(d.JobVersion) > core.MaxVersion || d.Agent.Validate() != nil || d.WalletVersion == 0 || !core.ValidTime(d.EvaluatedAt) || !d.Reason.Valid() || d.Outcome != PolicyDenied && d.Outcome != StaticRulesPassed {
		return core.ErrInvalidArgument
	}
	if d.Policy.Head.Version != 0 && (d.Policy.Head.Validate() != nil || d.Policy.Head.Scope.Wallet != d.Target.Wallet || d.Policy.Head.Scope.Environment != d.Target.Environment || d.Policy.Head.Scope.KeyRef != d.Plan.Binding.KeyRef || d.Policy.RulesHash == (RulesHash{}) || d.Policy.Activation.Validate() != nil || d.Policy.Activation.Scope != (core.OperationScope{InstanceID: d.Target.Wallet.InstanceID, WalletID: d.Target.Wallet.WalletID})) {
		return core.ErrInvalidArgument
	}
	if d.Outcome == StaticRulesPassed {
		if d.Reason != DecisionPassed || !(d.JobVersion == 3 && d.AttemptID == "" || d.JobVersion == 4 && core.ValidToken(d.AttemptID, core.MaxIdentifierBytes)) || d.ConfirmationProofHash == [32]byte{} || d.AgentRecordVersion == 0 || d.Policy.Head.Version == 0 || d.EVM.Generation == 0 || d.EVM.SlotVersion == 0 || d.EVM.AccountVersion == 0 || d.EVM.Rules.Reason != evm.RulesPassed || d.EVM.Rules.Usage.Validate() != nil {
			return core.ErrInvalidArgument
		}
	} else if d.Reason == DecisionPassed || d.EVM.Rules.Usage != (evm.PolicyUsage{}) || d.Reason == EVMRuleDenied && (!d.EVM.Rules.Reason.Valid() || d.EVM.Rules.Reason == evm.RulesPassed) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (d Decision) PassedStaticRules() bool {
	return d.Outcome == StaticRulesPassed && d.Validate() == nil
}
