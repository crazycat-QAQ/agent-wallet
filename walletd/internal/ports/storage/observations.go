package storage

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

// Observations cannot mutate Job, Nonce or Quota. Only authenticated signed
// reports are appended in the same Replay UOW; all results are provisional.
type ObservationRepository interface {
	LatestReport(context.Context, job.JobRef) (evm.BroadcastObservation, error)
	Report(context.Context, evm.BroadcastRequest, core.OperationRef, time.Time) (evm.BroadcastObservation, error)
	GetReport(context.Context, job.JobRef, string) (evm.BroadcastObservation, error)
	Reports(context.Context, job.JobRef, uint64, int) ([]evm.BroadcastObservation, error)
}
