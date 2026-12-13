package storage

import (
	"context"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	"time"
)

type ReconciliationRepository interface {
	Finalized(context.Context, evm.NonceAccount, evm.Nonce) (model.FinalizedRecord, error)
	Observe(context.Context, model.Observation) error
	Latest(context.Context, evm.NonceAccount, evm.Nonce) (model.Observation, error)
	Finalize(context.Context, evm.NonceSlot, model.FinalizedRecord) error
	Quarantine(context.Context, evm.NonceAccount, string) error
	QuarantineReason(context.Context, evm.NonceAccount) (string, error)
	Blocker(context.Context, evm.NonceAccount, uint64, uint64, time.Time) (model.Blocker, error)
}
