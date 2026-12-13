//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// CleanProtectorHistory runs in the operator's local maintenance window. The
// store's directory lock excludes other daemons; both gates protect in-process
// callers until the last checkpoint and file check finish.
func (s *Store) CleanProtectorHistory(ctx context.Context) error {
	return s.withMaintenance(ctx, backupTimeout, func(ctx context.Context, c *trackedConnection) error {
		if err := s.drainForCleanup(ctx); err != nil {
			return err
		}
		defer s.leaveCleanup()
		path, err := s.directory.DatabasePath(ctx)
		if err != nil {
			return err
		}
		pending, err := scalar(ctx, c, `SELECT EXISTS(SELECT 1 FROM protector_cleanup WHERE secret_scope='upgrade') OR EXISTS(
			SELECT 1 FROM password_change_receipts r LEFT JOIN protector_cleanup c USING(secret_scope, instance_id, wallet_id)
			WHERE r.credential_version > COALESCE(c.through_version,0))`)
		if err != nil {
			return err
		}
		if pending == int64(1) {
			if _, err = c.ExecContext(ctx, "VACUUM main", nil); err != nil {
				return err
			}
			if err = cleanCheckpoint(ctx, c, path); err != nil {
				return err
			}
			// A crash before these public progress writes leaves repeatable work.
			// Only pages already confirmed clean can be marked complete.
			if _, err = c.ExecContext(ctx, `INSERT INTO protector_cleanup SELECT secret_scope,instance_id,wallet_id,max(credential_version)
				FROM password_change_receipts GROUP BY secret_scope,instance_id,wallet_id
				ON CONFLICT(secret_scope,instance_id,wallet_id) DO UPDATE SET through_version=excluded.through_version`, nil); err != nil {
				return err
			}
			if _, err = c.ExecContext(ctx, "DELETE FROM protector_cleanup WHERE secret_scope='upgrade'", nil); err != nil {
				return err
			}
		} else if pending != int64(0) {
			return core.ErrStorageFailure
		}
		return cleanCheckpoint(ctx, c, path)
	})
}

func (s *Store) drainForCleanup(ctx context.Context) error {
	s.admissionMu.Lock()
	s.cleaning = true
	active := s.transactionDone
	s.admissionMu.Unlock()
	if active != nil {
		wait, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		select {
		case <-active:
		case <-wait.Done():
			s.leaveCleanup()
			return wait.Err()
		}
	}
	return nil
}
func (s *Store) leaveCleanup() { s.admissionMu.Lock(); s.cleaning = false; s.admissionMu.Unlock() }

func cleanCheckpoint(ctx context.Context, c driver.QueryerContext, path string) (err error) {
	rows, err := c.QueryContext(ctx, "PRAGMA main.wal_checkpoint(TRUNCATE)", nil)
	if err != nil {
		return err
	}
	defer func() {
		if e := rows.Close(); err == nil {
			err = e
		}
	}()
	values := make([]driver.Value, 3)
	if len(rows.Columns()) != 3 || rows.Next(values) != nil || values[0] != int64(0) || values[1] != int64(0) || values[2] != int64(0) || rows.Next(values) != io.EOF {
		return core.ErrStorageUnavailable
	}
	info, err := os.Lstat(path + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return core.ErrStorageUnavailable
	}
	return nil
}
