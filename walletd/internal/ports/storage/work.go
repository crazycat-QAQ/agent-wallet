package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

// WorkClaim fences scheduler bookkeeping. Business operations retain their own
// original IDs, state and CAS. A new token is required on every acquisition.
type WorkClaim struct {
	Instance                     core.InstanceID
	Worker, Job, Resource, Token string
	Attempts                     uint32
}
type WorkRepository interface {
	// WakeWalletTask makes an idle task eligible for the next scan without taking its lease.
	WakeWalletTask(context.Context, core.WalletRef, core.OperationID) error
	Acquire(context.Context, WorkClaim, time.Time, time.Time) (WorkClaim, bool, error)
	Finish(context.Context, WorkClaim, time.Time, time.Time) error // zero next deletes the scheduler checkpoint
}
