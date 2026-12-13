//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Proof of completed signing is durable before an exposure may survive a binding change.
func (s *configStore) CheckBindingRenewal(ctx context.Context, ref core.WalletRef) error {
	return s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		var busy bool
		e := tx.QueryRowContext(c, `SELECT EXISTS(
 SELECT 1 FROM mpc_sessions WHERE instance_id=?1 AND wallet_id=?2 AND state NOT IN ('COMPLETED','ABORTED') AND retirement_id IS NULL AND committed_creation IS NULL AND committed_refresh IS NULL AND (state!='UNKNOWN' OR (delivered_sign IS NULL AND closed_quota IS NULL AND peer_quota IS NULL))
 UNION ALL SELECT 1 FROM refresh_operations WHERE instance_id=?1 AND wallet_id=?2 AND finished=0
 UNION ALL SELECT 1 FROM transaction_jobs_v2 WHERE instance_id=?1 AND wallet_id=?2 AND state IN ('AGENT_CONFIRMED','SIGNING_PENDING','SIGNATURE_UNKNOWN','RECOVERY_REQUIRED')
 UNION ALL SELECT 1 FROM mpc_quota_entries q WHERE q.instance_id=?1 AND q.wallet_id=?2 AND (q.state='RESERVED'
 OR (q.state='EXPOSURE_LOCKED' AND NOT EXISTS(SELECT 1 FROM mpc_result_dispositions d WHERE d.instance_id=q.instance_id AND d.request_id=q.request_id)))
 )`, ref.InstanceID, ref.WalletID).Scan(&busy)
		if e != nil {
			return e
		}
		if busy {
			return core.ErrCommitUnknown
		}
		return nil
	})
}
