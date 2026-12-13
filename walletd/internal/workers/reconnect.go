package workers

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func SigningResults(n *pairing.TaskParticipant) Worker {
	return Worker{Name: "sign-results", Interval: 3 * time.Second, Immediate: true, Timeout: time.Minute, Scan: func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		rows, next, e := n.PendingResults(c, after, pageSize)
		if e != nil {
			return nil, "", e
		}
		return transactionPage(rows, next, func(ctx context.Context, ref job.JobRef) error {
			_, publish := n.PublishSign(ctx, ref)
			mirror := n.MirrorExposure(ctx, ref)
			recoverErr := n.RecoverSign(ctx, ref)
			if errors.Is(publish, core.ErrNotFound) {
				publish = nil
			}
			return errors.Join(recoverErr, mirror, publish)
		})
	}}
}

// Completed and interrupted sessions have a receipt-only transport path.
func RefreshReceipts(n *pairing.TaskParticipant, t TaskTransport, db storage.UnitOfWork) Worker {
	return refreshJobs(n, t, db, true)
}
func refreshJobs(n *pairing.TaskParticipant, t TaskTransport, db storage.UnitOfWork, resume bool) Worker {
	refresh := Worker{Name: "wallet-refresh", Interval: 2 * time.Second, Timeout: 5 * time.Minute, Immediate: true}
	if resume {
		refresh.Name = "refresh-receipts"
	}
	refresh.Scan = func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		ids, e := n.PendingRefresh(c, after, pageSize)
		if e != nil {
			return nil, "", e
		}
		var jobs []Job
		var next string
		if len(ids) > 0 {
			e = db.WithinTransaction(c, func(tx storage.TxPorts) error {
				for _, sid := range ids {
					r, e := tx.Refresh().Get(tx.Context(), sid)
					if e != nil {
						return e
					}
					session, e := tx.MPCSessions().Get(tx.Context(), sid)
					if e != nil {
						return e
					}
					run := t.RunRefresh
					if resume {
						if session.Record.State != m.Completed && session.Record.State != m.Unknown {
							continue
						}
						run = t.ResumeRefresh
					} else if session.Record.State != m.Created {
						continue
					}
					jobs = append(jobs, Job{sid, "wallet:" + string(r.Descriptor.Scope.WalletID), func(c context.Context) error { return run(c, sid) }})
				}
				return nil
			})
		}
		if len(ids) == pageSize {
			next = ids[len(ids)-1]
		}
		return jobs, next, e
	}
	return refresh
}
