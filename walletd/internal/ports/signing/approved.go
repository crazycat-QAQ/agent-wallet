package signing

import (
	"context"

	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// The source is trusted server composition, never supplied by an API caller.
// Resolve receives ONLY a lookup reference, not the claimed plan/digest. It must
// rebuild the final plan hash and chain digest and verify the original final-plan
// proof, receipt signature, current policy, reservation and authorizing identity.
// Current rechecks the same snapshot immediately before the final gate.
type ApprovalSource interface {
	Resolve(context.Context, signingmodel.SigningReference) (signingmodel.ApprovedSigningState, error)
	Current(context.Context, signingmodel.ApprovedSigningState) error
}

// Commit atomically rechecks approval/reservation/wallet/credentials and commits
// Exposure, receipt, signing attempt, audit/outbox and journal before returning.
// It must never issue a second execution for an already gated attempt or consumed
// reservation. Queries/reconciliation are separate; do not retry Commit here.
// Existing gated attempts/consumed reservations report ErrSigningUncertain (or
// ErrAlreadyExists, also treated as uncertain), never a fresh permission.
// ErrCommitUnknown means signing is forbidden and exposure must stay locked.
// Current verifies actual committed evidence AND current authorization, including
// the reservation's exact conversion to this exposure, rather than requiring a
// reservation to remain unconsumed after a successful gate.
type SignatureGate interface {
	Commit(context.Context, signingmodel.ApprovedSigningState, string) (signingmodel.SignatureGateCommit, error)
	Current(context.Context, signingmodel.ApprovedSigningState, signingmodel.SignatureGateCommit) error
}

// Only approved-plan signing, never naked SignHash. The adapter must invoke the
// execution guard at private-use boundaries and use only its own opaque handle.
// An algorithm implementation alone must not enable production signing.
type PlanSigner interface {
	SignApprovedPlan(context.Context, walletmodel.RootKeyHandle, signingmodel.Execution) (signingmodel.SignatureResult, error)
}

type LocalHDSigningService interface {
	SignApprovedPlan(context.Context, signingmodel.LocalHDSigningRequest) (signingmodel.SignatureResult, error)
}
