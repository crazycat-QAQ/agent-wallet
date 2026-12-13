// Package transaction defines public transaction workflow invariants. None of
// its values is an authorization, signing capability or verified chain evidence.
package transaction

import core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// JobState describes local preparation/signing progress only. Policy decisions,
// quota/exposure, MPC rounds and chain inclusion/finality have their own models.
type JobState string

const (
	IntentReceived   JobState = "INTENT_RECEIVED"
	Prepared         JobState = "PREPARED"
	AgentConfirmed   JobState = "AGENT_CONFIRMED"
	SigningPending   JobState = "SIGNING_PENDING"
	Signed           JobState = "SIGNED"
	SignatureUnknown JobState = "SIGNATURE_UNKNOWN"
	RecoveryRequired JobState = "RECOVERY_REQUIRED"
	Rejected         JobState = "REJECTED"
	Cancelled        JobState = "CANCELLED"
	Expired          JobState = "EXPIRED"
)

func (s JobState) Valid() bool {
	switch s {
	case IntentReceived, Prepared, AgentConfirmed, SigningPending, Signed, SignatureUnknown, RecoveryRequired, Rejected, Cancelled, Expired:
		return true
	default:
		return false
	}
}

// Terminal means local workflow terminal, NOT chain finality or quota release.
func (s JobState) Terminal() bool {
	return s == Signed || s == Rejected || s == Cancelled || s == Expired
}

type PlanState string

const (
	PlanAbsent      PlanState = "ABSENT"
	PlanPrepared    PlanState = "PREPARED"
	PlanConfirmed   PlanState = "CONFIRMED"
	PlanInvalidated PlanState = "INVALIDATED"
)

func (s PlanState) Valid() bool {
	return s == PlanAbsent || s == PlanPrepared || s == PlanConfirmed || s == PlanInvalidated
}

// TransitionKind distinguishes ordinary progress from reconciliation of an
// existing signing attempt. It is a rule selector, not permission supplied by
// an API caller. The future use case must verify the corresponding evidence.
type TransitionKind string

const (
	Progress  TransitionKind = "progress"
	Reconcile TransitionKind = "reconcile"
)

type Transition struct {
	From, To JobState
	Kind     TransitionKind
}

// Explicit directed edges; no implicit self transitions or UNKNOWN retries.
var transitions = [...]Transition{
	{IntentReceived, Prepared, Progress},
	{IntentReceived, Rejected, Progress},
	{IntentReceived, Cancelled, Progress},
	{IntentReceived, Expired, Progress},
	{Prepared, AgentConfirmed, Progress},
	{Prepared, Rejected, Progress},
	{Prepared, Cancelled, Progress},
	{Prepared, Expired, Progress},
	{AgentConfirmed, SigningPending, Progress},
	{AgentConfirmed, Rejected, Progress},
	{AgentConfirmed, Cancelled, Progress},
	{AgentConfirmed, Expired, Progress},
	{SigningPending, Signed, Progress},
	{SigningPending, SignatureUnknown, Progress},
	{SigningPending, RecoveryRequired, Progress},
	{SignatureUnknown, RecoveryRequired, Progress},
	{SignatureUnknown, Signed, Reconcile},
	{RecoveryRequired, Signed, Reconcile},
}

// Transitions returns a defensive copy for documentation/adapter validation.
func Transitions() []Transition {
	out := make([]Transition, len(transitions))
	copy(out, transitions[:])
	return out
}

func CheckTransition(from, to JobState, kind TransitionKind) error {
	if !from.Valid() || !to.Valid() || kind != Progress && kind != Reconcile {
		return core.ErrInvalidArgument
	}
	for _, edge := range transitions {
		if edge == (Transition{from, to, kind}) {
			return nil
		}
	}
	return core.ErrInvalidTransition
}

// CheckPlanTransition checks the Plan component of a successful Job transition.
// Same-state Plan edges mean the Job advanced while its Plan remained fixed;
// they are never standalone writes and do not permit editing Plan content.
func CheckPlanTransition(from, to PlanState) error {
	if !from.Valid() || !to.Valid() {
		return core.ErrInvalidArgument
	}
	switch from {
	case PlanAbsent:
		if to == PlanAbsent || to == PlanPrepared {
			return nil
		}
	case PlanPrepared:
		if to == PlanConfirmed || to == PlanInvalidated {
			return nil
		}
	case PlanConfirmed:
		if to == PlanConfirmed || to == PlanInvalidated {
			return nil
		}
	}
	return core.ErrInvalidTransition
}
