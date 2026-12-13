//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func (r *replacementRepository) List(ctx context.Context, q job.Query) (out []model.Record, err error) {
	if q.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		rows, e := tx.QueryContext(ctx, "SELECT request_id FROM main.replacement_records WHERE instance_id=? AND wallet_id=? AND principal_type='agent' AND principal_id=? AND credential_version=? AND request_id>? ORDER BY request_id LIMIT ?", q.Wallet.InstanceID, q.Wallet.WalletID, q.Agent.Credential.AgentID, uint64(q.Agent.Credential.CredentialVersion), q.AfterID, q.Limit)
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
		for _, id := range ids {
			v, e := readReplacement(ctx, tx, job.JobRef{Environment: q.Environment, Wallet: q.Wallet, RequestID: id})
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
