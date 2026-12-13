//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *deviceRecoveries) PutCancellation(ctx context.Context, ref core.WalletRef, v storage.ConfirmedCancellation) error {
	h, e := v.Batch.Digest()
	if e != nil {
		return e
	}
	if v.PlanHash == ([32]byte{}) || v.Index < 0 || v.Index >= len(v.Batch.Plans) || v.Proof.Validate() != nil || v.Proof.Message.Header.BodyHash != h || ref.WalletID != v.Batch.Wallet || ref.InstanceID != v.Batch.Local && ref.InstanceID != v.Batch.Policy {
		return core.ErrScopeMismatch
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return s.scope.use(ctx, func(c context.Context, t *sql.Tx) error {
		_, e := t.ExecContext(c, "INSERT INTO recovery_cancellation_plans(instance_id,wallet_id,request_id,batch_hash,plan_index,record) VALUES(?,?,?,?,?,?)", ref.InstanceID, ref.WalletID, r.CancellationID(h, v.Index), h[:], v.Index, raw)
		return insertError(e)
	})
}
func (s *deviceRecoveries) Cancellation(ctx context.Context, ref core.WalletRef, id string) (v storage.ConfirmedCancellation, err error) {
	err = s.scope.read(ctx, func(c context.Context, t *sql.Tx) error {
		var raw []byte
		if e := t.QueryRowContext(c, "SELECT record FROM recovery_cancellation_plans WHERE instance_id=? AND wallet_id=? AND request_id=?", ref.InstanceID, ref.WalletID, id).Scan(&raw); e != nil {
			return rowError(e)
		}
		if json.Unmarshal(raw, &v) != nil {
			return core.ErrStorageFailure
		}
		h, e := v.Batch.Digest()
		if e != nil || v.Proof.Validate() != nil || v.Proof.Message.Header.BodyHash != h || v.Index < 0 || v.Index >= len(v.Batch.Plans) || r.CancellationID(h, v.Index) != id || v.Batch.Wallet != ref.WalletID {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}

// The verified A-side import is the durable work item. A lease is scheduling
// metadata; only the original signed receipt can authorize a signing session.
func (s *deviceRecoveries) PendingCancellations(ctx context.Context, id core.InstanceID, env, after string, limit int) (out []job.JobRef, err error) {
	if !id.Valid() || limit < 1 || limit > core.MaxPageSize {
		return nil, core.ErrInvalidArgument
	}
	err = s.scope.read(ctx, func(c context.Context, t *sql.Tx) error {
		rows, e := t.QueryContext(c, `SELECT p.wallet_id,p.request_id FROM main.recovery_cancellation_plans p
 JOIN main.wallet_metadata w ON w.instance_id=p.instance_id AND w.wallet_id=p.wallet_id
 WHERE p.instance_id=? AND p.request_id>? AND w.state='RECOVERY_LOCKED'
 AND NOT EXISTS(SELECT 1 FROM main.peer_records r WHERE r.instance_id=p.instance_id AND r.record_id=p.request_id AND r.kind IN (?,?))
 ORDER BY p.request_id LIMIT ?`, id, after, peering.ResultReceived, peering.QuotaDecision, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			ref := job.JobRef{Environment: env, Wallet: core.WalletRef{InstanceID: id}}
			if e = rows.Scan(&ref.Wallet.WalletID, &ref.RequestID); e != nil {
				return e
			}
			out = append(out, ref)
		}
		return rows.Err()
	})
	return
}
