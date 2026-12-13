package storage

import (
	"context"
)

// MigrationRunner applies this binary's trusted, ordered forward migrations.
// Implementations reject incompatible history/checksums/newer schema versions.
// Schema and applied history must agree before success, and interruptions must
// be safely recoverable (SQLite uses one transaction). Retrying checks history
// first, including after an unknown commit; it never blindly reruns SQL.
// There is no runtime SQL input, down-migration or destructive override here.
type MigrationRunner interface {
	Migrate(ctx context.Context) error
}
