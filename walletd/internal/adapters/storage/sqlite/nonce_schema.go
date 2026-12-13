//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// The slot, job and evidence tables form a single authority. A missing
// table is a storage failure even when a lookup would otherwise find no rows.
func checkTransactionTables(ctx context.Context, tx *sql.Tx) error {
	const query = `SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN (
  'nonce_accounts_v2','nonce_allocations','nonce_slots','nonce_release_checkpoints',
  'transaction_jobs_v2','transaction_plans_v2','transaction_events_v2',
  'transaction_validities','transaction_abort_events',
  'transaction_confirmations','transaction_confirmation_events')`
	var count int
	if err := tx.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return err
	}
	if count != 11 {
		return core.ErrStorageFailure
	}
	return nil
}
