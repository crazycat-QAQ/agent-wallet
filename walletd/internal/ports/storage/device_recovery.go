package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

type DeviceRecoveryRepository interface {
	PendingCancellations(context.Context, core.InstanceID, string, string, int) ([]job.JobRef, error)
	Activate(context.Context, core.WalletRef, core.OperationID, identity.MessageTime) error
	Cancellation(context.Context, core.WalletRef, string) (ConfirmedCancellation, error)
	PutCancellation(context.Context, core.WalletRef, ConfirmedCancellation) error
	Begin(context.Context, core.WalletRef, Replacement) error
	Replacement(context.Context, core.WalletRef) (Replacement, error)
	Stage(context.Context, string, ConfigCandidate) error
	Freeze(context.Context, r.DeviceRecovery) error
	Get(context.Context, core.WalletRef) (r.DeviceRecovery, error)
}

type Replacement struct {
	Session   string
	Intent    r.Transfer
	Confirmed bool
}

type ConfirmedCancellation struct {
	Batch    r.CancellationBatch
	PlanHash [32]byte
	Index    int
	Proof    identity.SignedRecoveryCommand
}
