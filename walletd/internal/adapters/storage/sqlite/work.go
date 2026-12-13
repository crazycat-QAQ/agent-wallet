//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func (t *transactionPorts) Work() storage.WorkRepository { return &workRepository{t.scope} }

type workRepository struct{ scope *transactionScope }

func (r *workRepository) WakeWalletTask(ctx context.Context, ref core.WalletRef, id core.OperationID) error {
	if ref.Validate() != nil || !id.Valid() {
		return core.ErrInvalidArgument
	}
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(c, `UPDATE worker_leases SET next_ms=0
 WHERE instance_id=? AND worker='wallet-task' AND job=? AND resource=?
 AND token='' AND until_ms=0 AND next_ms>0`, ref.InstanceID, id, "wallet:"+string(ref.WalletID))
		return err
	})
}

func validWork(q storage.WorkClaim) bool {
	return q.Instance.Valid() && core.ValidToken(q.Worker, 128) && core.ValidToken(q.Job, 128) && core.ValidToken(q.Resource, 192) && core.ValidToken(q.Token, 128)
}
func (r *workRepository) Acquire(ctx context.Context, q storage.WorkClaim, now, until time.Time) (storage.WorkClaim, bool, error) {
	var held bool
	err := r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if !validWork(q) || !core.ValidTime(now) || !core.ValidTime(until) || until.UnixMilli() <= now.UnixMilli() || until.Sub(now) > 10*time.Minute {
			return core.ErrInvalidArgument
		}
		// Preserve backoff for the old job when a different job reclaims the resource.
		_, e := tx.ExecContext(c, "UPDATE worker_leases SET token='' WHERE instance_id=? AND resource=? AND token!='' AND until_ms<=?", q.Instance, q.Resource, now.UnixMilli())
		if e != nil {
			return e
		}
		res, e := tx.ExecContext(c, `INSERT INTO worker_leases(instance_id,worker,job,resource,token,until_ms,next_ms,attempts)
 SELECT ?,?,?,?,?,?,0,0 WHERE NOT EXISTS(SELECT 1 FROM worker_leases WHERE instance_id=? AND resource=? AND token!='')
 ON CONFLICT(instance_id,worker,job) DO UPDATE SET token=excluded.token,until_ms=excluded.until_ms
 WHERE worker_leases.resource=excluded.resource AND worker_leases.next_ms<=? AND worker_leases.until_ms<=?`, q.Instance, q.Worker, q.Job, q.Resource, q.Token, until.UnixMilli(), q.Instance, q.Resource, now.UnixMilli(), now.UnixMilli())
		if e != nil {
			return e
		}
		count, e := res.RowsAffected()
		if e != nil || count == 0 {
			return e
		}
		held = true
		return tx.QueryRowContext(c, "SELECT attempts FROM worker_leases WHERE instance_id=? AND worker=? AND job=?", q.Instance, q.Worker, q.Job).Scan(&q.Attempts)
	})
	return q, held && err == nil, err
}
func (r *workRepository) Finish(ctx context.Context, q storage.WorkClaim, now, next time.Time) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if !validWork(q) || !core.ValidTime(now) || !next.IsZero() && (!core.ValidTime(next) || next.Before(now)) {
			return core.ErrInvalidArgument
		}
		const match = " WHERE instance_id=? AND worker=? AND job=? AND token=? AND until_ms>?"
		args := []any{q.Instance, q.Worker, q.Job, q.Token, now.UnixMilli()}
		stmt := "DELETE FROM worker_leases"
		if !next.IsZero() {
			stmt = "UPDATE worker_leases SET token='',until_ms=0,next_ms=?,attempts=min(16,attempts+1)"
			args = append([]any{next.UnixMilli()}, args...)
		}
		res, e := tx.ExecContext(c, stmt+match, args...)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		if n != 1 {
			return core.ErrVersionConflict
		}
		return nil
	})
}
