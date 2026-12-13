package workers

import (
	"context"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func Events(db storage.UnitOfWork, svc *app.Service, id core.InstanceID, env string, role core.NodeRole) Worker {
	dest := outbox.Destination{ID: "local-events", Kind: outbox.CLI}
	if role == core.RolePolicy {
		dest.ID = "policy-events"
	}
	return Worker{Name: "outbox-events", Interval: 3 * time.Second, Timeout: time.Minute, Scan: func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		var ids []core.WalletID
		e := db.WithinTransaction(c, func(tx storage.TxPorts) error {
			var e error
			ids, e = tx.Outbox().DueWallets(tx.Context(), id, role, dest, after, time.Now().UTC(), pageSize)
			return e
		})
		if e != nil {
			return nil, "", e
		}
		var jobs []Job
		for _, wid := range ids {
			chain := audit.Chain{Environment: env, Wallet: core.WalletRef{InstanceID: id, WalletID: wid}, Actor: role}
			jobs = append(jobs, Job{string(wid), "events:" + string(wid), func(ctx context.Context) error {
				return svc.Dispatch(ctx, db, chain, dest, func(c context.Context, v app.Delivery) error {
					return db.WithinTransaction(c, func(tx storage.TxPorts) error {
						return tx.Outbox().Accept(tx.Context(), chain.Wallet, dest, v.Envelope)
					})
				})
			}})
		}
		next := ""
		if len(ids) == pageSize {
			next = string(ids[pageSize-1])
		}
		return jobs, next, nil
	}}
}
func AuditMirror(n *pairing.TaskParticipant) Worker {
	return Worker{Name: "audit-mirror", Interval: 5 * time.Second, Timeout: time.Minute, Scan: func(c context.Context, after string, pageSize int) ([]Job, string, error) {
		targets, next, e := n.WalletTargetsPage(c, after, pageSize)
		if e != nil {
			return nil, "", e
		}
		var jobs []Job
		for _, t := range targets {
			jobs = append(jobs, Job{string(t.WalletID), "mirror:" + string(t.WalletID), func(ctx context.Context) error { return n.SyncAuditMirror(ctx, t) }})
		}
		return jobs, next, nil
	}}
}
