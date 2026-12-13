//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"time"
)

const inspectionTimeout = 30 * time.Second

var _ storageports.DatabaseHealth = (*Store)(nil)

// A separately tracked connection allows WAL writers to continue even when the
// business pool has size one. Close still waits for this connection to drain.
// One maintenance task per Store bounds connections and expensive scans.
func (s *Store) withMaintenance(ctx context.Context, timeout time.Duration, action func(context.Context, *trackedConnection) error) (err error) {
	if s == nil || s.db == nil || s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	if err := rejectNestedTransaction(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.maintenanceGate.TryLock() {
		return domaincore.ErrStorageUnavailable
	}
	defer s.maintenanceGate.Unlock()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := s.connector.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}()
	tracked, ok := c.(*trackedConnection)
	if !ok {
		return domaincore.ErrStorageConfiguration
	}
	if err := action(ctx, tracked); err != nil {
		return storageError(ctx, err)
	}
	if s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	return s.connector.verifyDirectory(ctx)
}

// Health checks protected-file/connection settings, a real query and the schema
// head. It is intentionally not a full scan or proof of business correctness.
func (s *Store) Health(ctx context.Context) error {
	return s.withMaintenance(ctx, connectionSetupTimeout, func(ctx context.Context, c *trackedConnection) error {
		if err := expectScalar(ctx, c, "SELECT 1", int64(1)); err != nil {
			return err
		}
		return checkSchemaHead(ctx, c, len(s.migrations))
	})
}

func (s *Store) QuickCheck(ctx context.Context) error {
	return s.withMaintenance(ctx, inspectionTimeout, func(ctx context.Context, c *trackedConnection) error {
		return expectScalar(ctx, c, "PRAGMA main.quick_check(1)", "ok")
	})
}

func (s *Store) IntegrityCheck(ctx context.Context) error {
	return s.withMaintenance(ctx, inspectionTimeout, func(ctx context.Context, c *trackedConnection) error {
		return checkIntegrity(ctx, c)
	})
}

func expectScalar(ctx context.Context, c driver.QueryerContext, query string, want driver.Value) error {
	got, err := scalar(ctx, c, query)
	if err != nil {
		return err
	}
	switch want := want.(type) {
	case string:
		if got, ok := got.(string); ok && got == want {
			return nil
		}
	case int64:
		if got, ok := got.(int64); ok && got == want {
			return nil
		}
	}
	return domaincore.ErrStorageFailure
}

func checkSchemaHead(ctx context.Context, c driver.QueryerContext, head int) error {
	if err := expectScalar(ctx, c, "PRAGMA main.user_version", int64(head)); err != nil {
		return err
	}
	return expectScalar(ctx, c, "SELECT version FROM main.schema_migrations ORDER BY version DESC LIMIT 1", int64(head))
}

func checkIntegrity(ctx context.Context, c driver.QueryerContext) (err error) {
	if err := expectScalar(ctx, c, "PRAGMA main.integrity_check(1)", "ok"); err != nil {
		return err
	}
	rows, err := c.QueryContext(ctx, "PRAGMA main.foreign_key_check", nil)
	if err != nil {
		return err
	}
	defer func() {
		if e := rows.Close(); err == nil && e != nil {
			err = e
		}
	}()
	if len(rows.Columns()) != 4 {
		return domaincore.ErrStorageFailure
	}
	err = rows.Next(make([]driver.Value, 4))
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return domaincore.ErrStorageFailure // Do not expose offending table/row diagnostics.
}
