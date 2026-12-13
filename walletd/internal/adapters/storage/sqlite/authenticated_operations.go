//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Preserve support for repositories used by historical migration fixtures.
// Names are fixed release constants, never client-controlled SQL identifiers.
func authenticatedOperationsAvailable(ctx context.Context, tx *sql.Tx) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name='authenticated_operation_records'").Scan(&n)
	if err != nil {
		return false, err
	}
	if n < 0 || n > 1 {
		return false, domaincore.ErrStorageFailure
	}
	return n == 1, nil
}

func operationTable(kind domaincore.OperationKind) string {
	if kind == domaincore.OperationAuthenticatedRequest {
		return "main.authenticated_operation_records"
	}
	return "main.operation_records"
}

func idempotencyTable(kind domaincore.OperationKind) string {
	if kind == domaincore.OperationAuthenticatedRequest {
		return "main.authenticated_idempotency_records"
	}
	return "main.idempotency_records"
}

// Operation IDs keep the existing instance-wide uniqueness contract across the
// additive tables. BEGIN IMMEDIATE serializes this check with both inserts.
func operationIDExists(ctx context.Context, tx *sql.Tx, ref domaincore.OperationRef) (bool, error) {
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.operation_records WHERE instance_id=? AND operation_id=?", ref.Scope.InstanceID, ref.OperationID).Scan(&n); err != nil {
		return false, err
	}
	if n != 0 {
		return true, nil
	}
	available, err := authenticatedOperationsAvailable(ctx, tx)
	if err != nil || !available {
		return false, err
	}
	err = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.authenticated_operation_records WHERE instance_id=? AND operation_id=?", ref.Scope.InstanceID, ref.OperationID).Scan(&n)
	return n != 0, err
}
