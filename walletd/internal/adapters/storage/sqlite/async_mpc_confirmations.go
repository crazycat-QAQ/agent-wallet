//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func (r *transactionRepository) AsyncMPCConfirmation(ctx context.Context, ref job.JobRef) (queued bool, err error) {
	err = r.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		return tx.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM main.async_mpc_confirmations a
 JOIN main.transaction_confirmations t USING(instance_id,request_id)
 WHERE a.instance_id=? AND a.request_id=? AND t.wallet_id=?)`, ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.WalletID).Scan(&queued)
	})
	return
}

// A may start an unopened request during the original plan's lifetime. The
// separate result worker continues delivery for opened sessions after expiry.
func (r *transactionRepository) PendingAsyncMPC(ctx context.Context, id core.InstanceID, env, after string, limit int, now time.Time) (refs []job.JobRef, err error) {
	if !id.Valid() || limit < 1 || limit > core.MaxPageSize || !core.ValidTime(now) {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		rows, e := tx.QueryContext(c, `SELECT j.wallet_id,a.request_id FROM main.async_mpc_confirmations a
 JOIN main.transaction_jobs_v2 j USING(instance_id,request_id)
 JOIN main.transaction_validities v USING(instance_id,request_id)
 WHERE a.instance_id=? AND a.request_id>? AND j.environment=? AND j.state=? AND v.valid_until>?
 AND NOT EXISTS(SELECT 1 FROM main.peer_records p WHERE p.instance_id=a.instance_id AND p.record_id=a.request_id AND p.kind=?)
 ORDER BY a.request_id LIMIT ?`, id, after, env, job.AgentConfirmed, now.UTC().Format(businessTimeLayout), peering.QuotaDecision, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			ref := job.JobRef{Environment: env, Wallet: core.WalletRef{InstanceID: id}}
			if e = rows.Scan(&ref.Wallet.WalletID, &ref.RequestID); e != nil {
				return e
			}
			refs = append(refs, ref)
		}
		return rows.Err()
	})
	return
}
