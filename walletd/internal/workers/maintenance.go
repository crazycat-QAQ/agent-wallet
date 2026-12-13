package workers

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sort"
	"time"
)

func walletCheck(name string, db storage.UnitOfWork, id core.InstanceID, eligible func(model.WalletMetadata) bool, run func(context.Context, core.WalletRef) error) Worker {
	return Worker{Name: name, Interval: time.Minute, Timeout: 45 * time.Second, Scan: func(ctx context.Context, after string, pageSize int) ([]Job, string, error) {
		var jobs []Job
		var next string
		e := db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			rows, e := tx.Wallets().List(tx.Context(), model.WalletQuery{InstanceID: id, Page: model.PageRequest{AfterID: after, Limit: uint32(pageSize)}})
			if e != nil {
				return e
			}
			for _, w := range rows {
				if eligible(w) {
					ref := w.Ref
					jobs = append(jobs, Job{ID: string(ref.WalletID), Resource: "wallet:" + string(ref.WalletID), Run: func(c context.Context) error { return run(c, ref) }})
				}
			}
			if len(rows) == pageSize {
				next = string(rows[pageSize-1].Ref.WalletID)
			}
			return nil
		})
		return jobs, next, e
	}}
}
func Maintenance(db storage.UnitOfWork, id core.InstanceID, role core.NodeRole, anchors []recovery.TrustedJournalHead, backup func(context.Context, core.WalletRef) error, reconcile func(context.Context, core.WalletRef) error) []Worker {
	byWallet := map[core.WalletID]recovery.TrustedJournalHead{}
	for _, h := range anchors {
		byWallet[h.Wallet] = h
	}
	journal := walletCheck("critical-journal", db, id, func(w model.WalletMetadata) bool {
		return role == core.RolePolicy && w.Mode == core.WalletMPC2of2 || role == core.RoleLocal && w.Mode == core.WalletLocalHD
	}, func(ctx context.Context, ref core.WalletRef) error {
		return db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			return tx.AuthorityStateRecoveryGuard().VerifyWallet(tx.Context(), ref, role, byWallet[ref.WalletID])
		})
	})
	// Include independently retained heads even if the wallet row itself
	// disappeared. Startup validates the same configured anchors.
	if len(byWallet) > 0 {
		original := journal.Scan
		journal.Scan = func(ctx context.Context, after string, pageSize int) ([]Job, string, error) {
			jobs, next, e := original(ctx, after, pageSize)
			if e != nil {
				return nil, "", e
			}
			present := map[string]bool{}
			for _, j := range jobs {
				present[j.ID] = true
			}
			for wid, h := range byWallet {
				key := string(wid)
				if key <= after || next != "" && key > next || present[key] {
					continue
				}
				ref := core.WalletRef{InstanceID: id, WalletID: wid}
				jobs = append(jobs, Job{ID: key, Resource: "wallet:" + key, Run: func(c context.Context) error {
					return db.WithinTransaction(c, func(tx storage.TxPorts) error {
						return tx.AuthorityStateRecoveryGuard().VerifyWallet(tx.Context(), ref, role, h)
					})
				}})
			}
			sort.Slice(jobs, func(i, j int) bool { return jobs[i].ID < jobs[j].ID })
			if len(jobs) > pageSize {
				jobs = jobs[:pageSize]
				next = jobs[pageSize-1].ID
			}
			return jobs, next, nil
		}
	}
	backupJob := walletCheck("backup-health", db, id, func(w model.WalletMetadata) bool {
		return w.State == core.WalletActive || w.State == core.WalletLocked || w.State == core.WalletRecoveryLocked || w.State == core.WalletBackupReady
	}, backup)
	jobs := []Worker{journal, backupJob}
	if role == core.RolePolicy {
		jobs = append(jobs, walletCheck("owner-recovery", db, id, func(w model.WalletMetadata) bool { return w.State == core.WalletRecoveryLocked }, reconcile))
	}
	return jobs
}
