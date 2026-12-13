package storage

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

// Public policy history and immutable activation receipts share the caller's
// transaction with credential changes, Owner replay and Operation results.
// Activate does not authenticate, sign, release a lease or commit on its own.
type PolicyRepository interface {
	GetCurrent(context.Context, core.WalletRef) (policy.Record, error)
	Get(context.Context, policy.RecordRef) (policy.Record, error)
	GetActivation(context.Context, core.OperationRef) (policy.ActivationRecord, error)
	Activate(context.Context, policy.ActivationRecord) error
}
