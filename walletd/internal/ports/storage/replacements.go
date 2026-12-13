package storage

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

type ReplacementRepository interface {
	SourceAgent(context.Context, model.Record) (*job.AgentBinding, error)
	CompleteMPC(context.Context, job.JobRef, time.Time) (model.Record, error)
	List(context.Context, job.Query) ([]model.Record, error)
	CreateGrant(context.Context, model.GrantRecord) error
	Grant(context.Context, core.WalletRef, string) (model.GrantRecord, error)
	Find(context.Context, model.PrepareRequest) (model.Record, error)
	Get(context.Context, job.JobRef) (model.Record, error)
	ForSlot(context.Context, evm.NonceLeaseRef, core.StateVersion) ([]model.Record, error)
	Prepare(context.Context, model.Record, *model.Allocation) error
	Confirm(context.Context, model.ConfirmRequest, core.OperationRef, time.Time) (model.Record, error)
	Authorize(context.Context, quota.Head, model.Certificate) error
	Certificate(context.Context, job.JobRef, string) (model.Certificate, error)
	Lock(context.Context, quota.Head, model.Certificate) error
	Abort(context.Context, model.AbortRequest, core.OperationRef, time.Time) (model.Record, error)
}
