package workers

import (
	"context"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type TaskTransport interface {
	Run(context.Context, core.OperationID) error
	RunRefresh(context.Context, string) error
	ResumeRefresh(context.Context, string) error
	AlgorithmAvailable() bool
	CompletionAvailable() bool
	PullPolicy(context.Context, pairing.PolicyTarget) error
}

func transactionPage(rows []job.JobRef, next string, process func(context.Context, job.JobRef) error) ([]Job, string, error) {
	var jobs []Job
	for _, ref := range rows {
		jobs = append(jobs, Job{ref.RequestID, "wallet:" + string(ref.Wallet.WalletID), func(c context.Context) error { return process(c, ref) }})
	}
	return jobs, next, nil
}
func Quota(name string, pending func(context.Context, string, int) ([]job.JobRef, error), process func(context.Context, job.JobRef) error) Worker {
	return Worker{Name: name, Interval: 10 * time.Second, Timeout: time.Minute, Scan: func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		rows, e := pending(c, after, pageSize)
		if e != nil {
			return nil, "", e
		}
		next := ""
		if len(rows) == pageSize {
			next = rows[len(rows)-1].RequestID
		}
		return transactionPage(rows, next, process)
	}}
}
func LocalTasks(n *pairing.TaskParticipant, t TaskTransport, db storage.UnitOfWork, id core.InstanceID) []Worker {
	task := Worker{Name: "wallet-task", PageSize: 16, Interval: 2 * time.Second, Timeout: 5 * time.Minute, Immediate: true}
	task.Scan = func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		ids, e := n.Pending(c, after, pageSize, t.AlgorithmAvailable(), t.CompletionAvailable())
		if e != nil {
			return nil, "", e
		}
		var jobs []Job
		var next string
		if len(ids) > 0 {
			e = db.WithinTransaction(c, func(tx storage.TxPorts) error {
				for _, op := range ids {
					row, e := tx.OwnerTasks().Get(tx.Context(), id, op)
					if e != nil {
						return e
					}
					jobs = append(jobs, Job{string(op), "wallet:" + string(row.Task.Wallet.WalletID), func(c context.Context) error { return t.Run(c, op) }})
				}
				return nil
			})
		}
		if len(ids) == pageSize {
			next = string(ids[len(ids)-1])
		}
		return jobs, next, e
	}
	// A checks a read-only policy head. B can become ready or receive the first
	// grant between any two polls, including after rejecting an earlier read.
	policies := Worker{Name: "policy-sync", Interval: 10 * time.Second, Timeout: time.Minute, Immediate: true, PollOnError: true, Scan: func(ctx context.Context, after string, pageSize int) ([]Job, string, error) {
		targets, next, e := n.WalletTargetsPage(ctx, after, pageSize)
		if e != nil {
			return nil, "", e
		}
		var jobs []Job
		for _, target := range targets {
			jobs = append(jobs, Job{string(target.WalletID), "policy:" + string(target.WalletID), func(c context.Context) error { return t.PullPolicy(c, target) }})
		}
		return jobs, next, nil
	}}
	ordinary := Quota("mpc-confirmations", n.PendingAsyncMPC, n.ResumeAsyncMPC)
	ordinary.Immediate = true
	ordinary.Interval = 3 * time.Second
	return []Worker{ordinary, task, refreshJobs(n, t, db, false), policies, RecoveryCancellations(n), SigningResults(n), RefreshReceipts(n, t, db), Quota("quota-mirrors", n.PendingQuotaMirrors, n.SyncQuotaDecision)}
}

func RecoveryCancellations(n *pairing.TaskParticipant) Worker {
	w := Quota("recovery-cancellations", n.PendingCancellations, n.ResumeCancellation)
	w.Immediate = true
	w.Interval = 3 * time.Second
	return w
}
