//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	modernsqlite "modernc.org/sqlite"
	"net/url"
	"time"
)

const backupTimeout = 5 * time.Minute

var _ storageports.DatabaseBackup = (*Store)(nil)

func (s *Store) Backup(ctx context.Context) (id storagemodel.BackupID, err error) {
	return s.backupAtHead(ctx, s.backupDirectory, len(s.migrations))
}

func (s *Store) backupAtHead(ctx context.Context, directory localfs.Options, head int) (id storagemodel.BackupID, err error) {
	err = s.withMaintenance(ctx, backupTimeout, func(ctx context.Context, source *trackedConnection) (err error) {
		if directory.Path == "" {
			return domaincore.ErrStorageConfiguration
		}
		if err := s.directory.ValidateBackupRoot(ctx, directory.Path); err != nil {
			return err
		}
		stage, err := localfs.NewSnapshot(ctx, directory)
		if err != nil {
			return err
		}
		id = storagemodel.BackupID(stage.ID())
		defer func() {
			if e := stage.Close(); e != nil && err == nil {
				err = e
			}
		}()
		path, err := stage.Path(ctx)
		if err != nil {
			return err
		}
		// SQLite's VACUUM INTO creates a consistent logical snapshot, including
		// committed WAL contents. The source is unchanged; no raw file copying.
		// The bound absolute path points to our newly created empty 0600 file.
		if _, err := source.ExecContext(ctx, "VACUUM main INTO ?", []driver.NamedValue{{Ordinal: 1, Value: path}}); err != nil {
			return err
		}
		if _, err := stage.Path(ctx); err != nil {
			return err
		} // Recheck inode/permissions.
		if err := inspectSnapshot(ctx, path, head); err != nil {
			return err
		}
		if s.connector.isClosing() {
			return domaincore.ErrStorageClosed
		}
		if s.connector.closeFailed() {
			return domaincore.ErrStorageFailure
		}
		if err := s.connector.verifyDirectory(ctx); err != nil {
			return err
		}
		return stage.Publish(ctx)
	})
	return id, err
}

// Only a completed, private staging file is opened immutable/read-only. This is
// not safe for the live database and must never be used as its connection mode.
func inspectSnapshot(ctx context.Context, path string, head int) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = url.Values{"mode": {"ro"}, "immutable": {"1"}, "_defensive": {"true"}, "_pragma": {"trusted_schema(0)", "query_only(1)", "foreign_keys(1)", "temp_store(2)"}}.Encode()
	c, err := (&modernsqlite.Driver{}).Open(u.String())
	if err != nil {
		return err
	}
	defer func() {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}()
	q, ok := c.(driver.QueryerContext)
	if !ok {
		return domaincore.ErrStorageConfiguration
	}
	for _, setting := range []pragmaSetting{{"trusted_schema", "", int64(0)}, {"query_only", "", int64(1)}, {"foreign_keys", "", int64(1)}, {"temp_store", "", int64(2)}} {
		if err := verifyPragma(ctx, q, setting); err != nil {
			return err
		}
	}
	if err := checkSchemaHead(ctx, q, head); err != nil {
		return err
	}
	if err := verifyNoExtensions(ctx, q); err != nil {
		return err
	}
	return checkIntegrity(ctx, q)
}
