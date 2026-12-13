package storage

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

// ConfirmedPlan contains the three records checked together when verifying
// an Agent confirmation. Current can have advanced past AGENT_CONFIRMED.
type ConfirmedPlan struct {
	Confirmation evm.ConfirmationRecord
	Prepared     evm.PreparedRecord
	Current      tx.Job
}

// TransactionRepository preserves initial Prepare outcomes independently of
// current Job progress. All methods join the caller's transaction; no signing.
type TransactionRepository interface {
	CompleteMPC(context.Context, tx.JobRef, signing.SignatureCommitment, string, time.Time) (tx.Job, error)
	List(context.Context, tx.Query) ([]tx.Job, error)
	FindEventJob(context.Context, tx.JobRef, audit.Fact) (tx.Job, error)
	ConfirmedPlan(context.Context, tx.JobRef) (ConfirmedPlan, error)
	GetConfirmation(context.Context, tx.JobRef) (evm.ConfirmationRecord, error)
	Confirm(context.Context, evm.ConfirmRequest, core.OperationRef, time.Time, bool) (evm.ConfirmationRecord, error)
	AsyncMPCConfirmation(context.Context, tx.JobRef) (bool, error)
	PendingAsyncMPC(context.Context, core.InstanceID, string, string, int, time.Time) ([]tx.JobRef, error)
	GetAbort(context.Context, tx.JobRef) (evm.NonceReleaseCheckpoint, error)
	Abort(context.Context, evm.AbortRequest, core.OperationRef, time.Time) (evm.NonceReleaseCheckpoint, error)
	FindPrepared(context.Context, evm.PrepareKey) (evm.PreparedRecord, error)
	GetPrepared(context.Context, tx.JobRef) (evm.PreparedRecord, error)
	CreatePrepared(context.Context, evm.PreparedRecord) error
	GetJob(context.Context, tx.JobRef) (tx.Job, error)
	CompareAndSet(context.Context, tx.Expected, tx.Job, tx.TransitionKind) error
}
