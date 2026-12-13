package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// All reads use the caller's UOW. A missing/corrupt ledger cannot become zero.
type QuotaRepository interface {
	ObserveMPC(context.Context, job.JobRef, reconciliation.Observation) error
	MPCObservation(context.Context, job.JobRef) (reconciliation.Observation, error)
	PendingLocal(context.Context, core.InstanceID, string, string, int) ([]job.JobRef, error)
	PendingMPC(context.Context, core.InstanceID, string, string, int) ([]job.JobRef, error)
	SaveMPCPlan(context.Context, job.JobRef, evm.TransactionPlan, uint64) error
	MPCPlan(context.Context, job.JobRef) (evm.EvidenceQuery, error)
	MPCResolution(context.Context, job.JobRef) (quota.MPCResolution, error)
	ResolveMPC(context.Context, quota.Head, quota.MPCResolution) error
	ReserveMPC(context.Context, quota.Head, quota.Entry) error
	Verify(context.Context, job.JobRef) error
	Exposure(context.Context, job.JobRef) (quota.GateRecord, error)
	LockExposure(context.Context, quota.Head, quota.SignedExposure) (quota.GateRecord, error)
	LockMPC(context.Context, quota.Head, quota.SignedExposure) (quota.GateRecord, error)
	Settlement(context.Context, job.JobRef) (quota.SettlementRecord, error)
	Settle(context.Context, quota.Head, quota.SettlementRecord) error
	Snapshot(context.Context, quota.Scope) (quota.Snapshot, error)
	Get(context.Context, job.JobRef) (quota.Entry, error)
	Authorization(context.Context, job.JobRef) (quota.SignedAuthorization, error)
	Reserve(context.Context, quota.Head, quota.SignedAuthorization) error
}
