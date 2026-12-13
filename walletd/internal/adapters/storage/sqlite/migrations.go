//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

const migrationTimeout = 30 * time.Second

// StartupMigrationTimeout allows a full old-head backup followed by DDL.
const StartupMigrationTimeout = backupTimeout + migrationTimeout

var _ storageports.MigrationRunner = (*Store)(nil)

// Migrate applies the binary's catalogue in one SQLite transaction. No runtime
// SQL or down/force option exists. A fresh read validates history before retrying.
func (s *Store) Migrate(ctx context.Context) (err error) {
	if s == nil || s.db == nil || s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	if err := rejectNestedTransaction(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, StartupMigrationTimeout)
	defer cancel()
	if err := s.connector.verifyDirectory(ctx); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return storageError(ctx, err)
	}
	defer func() {
		// Always discard the migration connection. In particular a failed COMMIT
		// must not put a native connection with an uncertain transaction into the pool.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
		if err == nil && s.connector.closeFailed() {
			err = domaincore.ErrStorageFailure
		}
	}()
	tx, err := conn.BeginTx(ctx, nil) // The private connector uses BEGIN IMMEDIATE.
	if err != nil {
		return storageError(ctx, err)
	}
	defer tx.Rollback()
	head, err := checkHistory(ctx, tx, s.migrations)
	if err != nil {
		return err
	}
	// BEGIN IMMEDIATE pins the pre-upgrade state. The backup uses its own
	// WAL reader and publishes a verified image before any target DDL runs.
	if head > 0 && head < len(s.migrations) {
		target := s.backupDirectory
		if target.Path == "" {
			target.Path = s.migrationBackupPath
		}
		if _, e := s.backupAtHead(ctx, target, head); e != nil {
			return errors.Join(domaincore.ErrMigrationRequired, e)
		}
	}
	for _, m := range s.migrations[head:] {
		if _, err = tx.ExecContext(ctx, m.sql); err != nil {
			return migrationExecutionError(ctx, err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO main.schema_migrations(version,name,checksum,applied_at) VALUES(?,?,?,?)", m.version, m.name, m.checksum[:], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return migrationExecutionError(ctx, err)
		}
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA main.user_version = %d", m.version)); err != nil {
			return migrationExecutionError(ctx, err)
		}
	}
	if _, err = checkHistory(ctx, tx, s.migrations); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return domaincore.ErrCommitUnknown
	}
	return nil
}

func checkHistory(ctx context.Context, tx *sql.Tx, catalog []migration) (int, error) {
	var head int
	if err := tx.QueryRowContext(ctx, "PRAGMA main.user_version").Scan(&head); err != nil {
		return 0, storageError(ctx, err)
	}
	if head > len(catalog) {
		return 0, domaincore.ErrSchemaTooNew
	}
	if head < 0 {
		return 0, domaincore.ErrMigrationHistory
	}
	var kind string
	err := tx.QueryRowContext(ctx, "SELECT type FROM main.sqlite_schema WHERE name = 'schema_migrations'").Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		if head != 0 {
			return 0, domaincore.ErrMigrationHistory
		}
		var objects int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*'").Scan(&objects); err != nil {
			return 0, storageError(ctx, err)
		}
		if objects != 0 {
			return 0, domaincore.ErrMigrationHistory
		} // Never adopt an unmanaged DB.
		return 0, nil
	}
	if err != nil {
		return 0, storageError(ctx, err)
	}
	if kind != "table" || head == 0 {
		return 0, domaincore.ErrMigrationHistory
	}
	rows, err := tx.QueryContext(ctx, "SELECT version,name,checksum,applied_at FROM main.schema_migrations ORDER BY version")
	if err != nil {
		return 0, migrationHistoryError(ctx, err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var v int
		var name, applied string
		var checksum []byte
		if err := rows.Scan(&v, &name, &checksum, &applied); err != nil {
			return 0, migrationHistoryError(ctx, err)
		}
		if v > len(catalog) {
			return 0, domaincore.ErrSchemaTooNew
		}
		if v != count+1 || v > head {
			return 0, domaincore.ErrMigrationHistory
		}
		m := catalog[count]
		if name != m.name {
			return 0, domaincore.ErrMigrationHistory
		}
		if !bytes.Equal(checksum, m.checksum[:]) {
			return 0, domaincore.ErrMigrationChecksum
		}
		when, err := time.Parse(time.RFC3339Nano, applied)
		if err != nil || !validMigrationTime(when) {
			return 0, domaincore.ErrMigrationHistory
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, migrationHistoryError(ctx, err)
	}
	if err := rows.Close(); err != nil {
		return 0, migrationHistoryError(ctx, err)
	}
	if count != head {
		return 0, domaincore.ErrMigrationHistory
	}
	return head, nil
}

func validMigrationTime(t time.Time) bool { _, offset := t.Zone(); return !t.IsZero() && offset == 0 }

func migrationExecutionError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e := storageError(ctx, err); e == domaincore.ErrStorageUnavailable {
		return e
	}
	return domaincore.ErrMigrationFailed
}

func migrationHistoryError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e := storageError(ctx, err); e == domaincore.ErrStorageUnavailable {
		return e
	}
	return domaincore.ErrMigrationHistory
}
