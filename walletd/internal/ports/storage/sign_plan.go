package storage

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// LocalSignPlan returns the original confirmed bytes for either type of job.
func LocalSignPlan(c context.Context, tx TxPorts, ref job.JobRef) (evm.TransactionPlan, [32]byte, error) {
	p, e := tx.Transactions().GetPrepared(c, ref)
	if e == nil {
		return p.Plan, p.Job.Plan.Hash, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return evm.TransactionPlan{}, [32]byte{}, e
	}
	r, e := tx.Replacements().Get(c, ref)
	if errors.Is(e, core.ErrNotFound) {
		v, e := tx.DeviceRecovery().Cancellation(c, ref.Wallet, ref.RequestID)
		if e != nil {
			return evm.TransactionPlan{}, [32]byte{}, e
		}
		plan, e := v.Batch.Plans[v.Index].Plan()
		if e != nil {
			return plan, [32]byte{}, e
		}
		return plan, v.PlanHash, nil
	}
	if e != nil {
		return evm.TransactionPlan{}, [32]byte{}, e
	}
	if r.Confirmation == nil {
		return evm.TransactionPlan{}, [32]byte{}, core.ErrAuthorizationDenied
	}
	return r.Plan, r.PlanHash, nil
}
