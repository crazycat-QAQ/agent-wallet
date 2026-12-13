package storage

import (
	"context"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

// DatabaseHealth reports storage availability and structural integrity, not
// authorization, wallet readiness or the correctness of business transitions.
// Checks have bounded contexts and return sanitized errors, never raw diagnostics.
type DatabaseHealth interface {
	Health(ctx context.Context) error
	QuickCheck(ctx context.Context) error
	// IntegrityCheck includes a separate foreign-key check.
	IntegrityCheck(ctx context.Context) error
}

// DatabaseBackup creates a consistent snapshot under trusted adapter startup
// configuration. No client-supplied filesystem path or restore API is exposed.
// Nil error means checked, durable publication succeeded. A nonempty ID with
// an error is for operator reconciliation only: it is NOT a successful backup.
// Snapshots may predate later operations; they never authorize automatic resume.
type DatabaseBackup interface {
	Backup(ctx context.Context) (storagemodel.BackupID, error)
}
