//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func (r *transactionRepository) List(ctx context.Context, q job.Query) (out []job.Job, err error) {
	if q.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := checkTransactionTables(ctx, tx); e != nil {
			return e
		}
		binding, e := json.Marshal(q.Agent)
		if e != nil {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT "+transactionJobColumns+" FROM main.transaction_jobs_v2 WHERE instance_id=? AND wallet_id=? AND environment=? AND json_extract(CAST(job AS TEXT),'$.Agent')=? AND request_id>? ORDER BY request_id LIMIT ?", q.Wallet.InstanceID, q.Wallet.WalletID, q.Environment, string(binding), q.AfterID, q.Limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			v, e := scanTransactionJob(rows, q.Wallet, q.Environment)
			if e != nil {
				return e
			}
			if v.Agent != q.Agent {
				return core.ErrStorageFailure
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (r *transactionRepository) FindEventJob(ctx context.Context, scope job.JobRef, f audit.Fact) (out job.Job, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if f.Validate() != nil || scope.Wallet.Validate() != nil || !core.ValidToken(scope.Environment, 64) {
			return core.ErrInvalidArgument
		}
		if f.Kind != audit.Signed && f.Kind != audit.SignatureUnknown {
			scope.RequestID = f.SubjectID
			var e error
			out, e = readTransactionJob(ctx, tx, scope)
			return e
		}
		field := "$.Result.Hash"
		if f.Kind == audit.SignatureUnknown {
			field = "$.Plan.Hash"
		}
		if e := checkTransactionTables(ctx, tx); e != nil {
			return e
		}
		hash, e := json.Marshal(f.StateHash)
		if e != nil {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT request_id FROM main.transaction_jobs_v2 WHERE instance_id=? AND wallet_id=? AND environment=? AND json_extract(job,'"+field+"')=? LIMIT 2", scope.Wallet.InstanceID, scope.Wallet.WalletID, scope.Environment, string(hash))
		if e != nil {
			return e
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return e
			}
			ids = append(ids, id)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		if len(ids) == 0 {
			return core.ErrNotFound
		}
		if len(ids) != 1 {
			return core.ErrStorageFailure
		}
		scope.RequestID = ids[0]
		out, e = readTransactionJob(ctx, tx, scope)
		return e
	})
	if err != nil {
		return job.Job{}, err
	}
	return out, nil
}
