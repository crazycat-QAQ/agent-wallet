//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/migrations"
	modernsqlite "modernc.org/sqlite"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultBusyTimeout     = 5 * time.Second
	DefaultMaxOpenConns    = 1
	connectionSetupTimeout = 5 * time.Second
)

// Options is trusted startup configuration. No raw DSN, SQL, PRAGMA, extension,
// arbitrary database filename or read-only/memory mode is accepted.
type Options struct {
	AuthorityLoss   domaincore.NodeRole // trusted offline declaration; empty for an ordinary open
	Directory       localfs.Options
	BusyTimeout     time.Duration // zero = 5s; otherwise whole milliseconds in [1, 5000].
	MaxOpenConns    int           // zero = 1; otherwise [1, 8].
	BackupDirectory string        // Optional trusted absolute root; empty disables Backup.
}

// Store owns the pool AND its directory lease. SQL handles remain package-private
// for future Repository/UoW implementations, not an application/API escape hatch.
// Do not copy Store. Close starts shutdown even if the waiting context expires.
type Store struct {
	authorityBlocked    atomic.Bool
	db                  *sql.DB
	connector           *secureConnector
	directory           *localfs.Directory
	closeOnce           sync.Once
	closeDone           chan struct{}
	closeErr            error
	migrations          []migration
	cleaning            bool
	admissionMu         sync.Mutex
	transactionDone     chan struct{}
	backgroundWriter    bool
	maintenanceGate     sync.Mutex // One bounded maintenance task, separate from writers.
	recoveryFiles       *localfs.RecoveryFiles
	migrationBackupPath string
	backupDirectory     localfs.Options
}

func Open(ctx context.Context, opts Options) (*Store, error) {
	catalog, err := loadMigrations(migrations.Files())
	if err != nil {
		return nil, err
	}
	return openWithMigrations(ctx, opts, catalog, &modernsqlite.Driver{})
}

// The driver/catalogue seam is package-private for fault tests; public callers
// always receive this binary's embedded scripts and the pinned native driver.
func openWithMigrations(ctx context.Context, opts Options, catalog []migration, native driver.Driver) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.BusyTimeout == 0 {
		opts.BusyTimeout = DefaultBusyTimeout
	}
	if opts.MaxOpenConns == 0 {
		opts.MaxOpenConns = DefaultMaxOpenConns
	}
	if opts.BusyTimeout < time.Millisecond || opts.BusyTimeout > DefaultBusyTimeout || opts.BusyTimeout%time.Millisecond != 0 || opts.MaxOpenConns < 1 || opts.MaxOpenConns > 8 {
		return nil, domaincore.ErrInvalidArgument
	}
	if p := opts.BackupDirectory; p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsRune(p, '\x00') || p == opts.Directory.Path || strings.HasPrefix(p, opts.Directory.Path+string(filepath.Separator))) {
		return nil, domaincore.ErrInvalidArgument
	}
	if opts.AuthorityLoss != "" && !opts.AuthorityLoss.Valid() {
		return nil, domaincore.ErrInvalidArgument
	}
	acquire := localfs.Acquire
	if opts.AuthorityLoss != "" {
		acquire = localfs.AcquireForAuthorityLoss
	}
	dir, err := acquire(ctx, opts.Directory)
	if err != nil {
		return nil, err
	}
	blocked, err := dir.AuthorityBlocked(ctx, opts.AuthorityLoss != "")
	if err != nil {
		dir.Close()
		return nil, err
	}
	path, err := dir.PrepareDatabaseFile(ctx)
	if err != nil {
		if closeErr := dir.Close(); closeErr != nil {
			return nil, closeErr
		}
		if blocked && opts.AuthorityLoss.Valid() {
			return nil, blockedError(opts.AuthorityLoss)
		}
		return nil, err
	}
	// Escaping prevents '?'/'#'/'%' in a legitimate path becoming URI options.
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_defensive": {"true"}}
	u.RawQuery = q.Encode()
	c := &secureConnector{native: native, dsn: u.String(), directory: dir,
		busyMS: int64(opts.BusyTimeout / time.Millisecond), drained: make(chan struct{})}
	s := &Store{connector: c, directory: dir, closeDone: make(chan struct{}), migrations: catalog}
	s.authorityBlocked.Store(blocked)
	fileOpts := opts.Directory
	fileOpts.Path = fileOpts.Path + ".recovery-packages"
	s.recoveryFiles = localfs.NewRecoveryFiles(fileOpts)
	s.migrationBackupPath = opts.Directory.Path + ".migration-backups"
	s.backupDirectory = opts.Directory
	s.backupDirectory.Path = opts.BackupDirectory
	if opts.Directory.AIUID != nil {
		uid := *opts.Directory.AIUID
		s.backupDirectory.AIUID = &uid
	}
	s.db = sql.OpenDB(c)
	s.db.SetMaxOpenConns(opts.MaxOpenConns)
	s.db.SetMaxIdleConns(opts.MaxOpenConns)
	if err := s.Verify(ctx); err != nil {
		// No caller can own a connection yet. Shutdown drains any pool opener
		// still in flight before releasing the directory, even if ctx expired.
		if closeErr := s.Close(context.Background()); closeErr != nil {
			return nil, closeErr
		}
		return nil, err
	}
	if err := s.Migrate(ctx); err != nil {
		if closeErr := s.Close(context.Background()); closeErr != nil {
			return nil, closeErr
		}
		return nil, err
	}
	return s, nil
}

// Verify checks readiness of a checked-out connection plus the live files.
// Every other physical connection is independently checked by its connector.
func (s *Store) Verify(ctx context.Context) error {
	if s == nil || s.db == nil || s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	if err := rejectNestedTransaction(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, connectionSetupTimeout)
	defer cancel()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return storageError(ctx, err)
	}
	defer conn.Close()
	err = conn.Raw(func(raw any) error {
		c, ok := raw.(*trackedConnection)
		if !ok {
			return domaincore.ErrStorageConfiguration
		}
		return verifySettings(ctx, c.physicalConnection, s.connector.busyMS)
	})
	if err != nil {
		return storageError(ctx, err)
	}
	return s.connector.verifyDirectory(ctx)
}

// Close prevents new connections immediately, then waits for every native
// connection (including borrowed ones and in-flight opens) to really close.
// A timeout stops waiting, not shutdown, and NEVER releases the lock early.
// An uncertain native close retains the directory lock until process exit.
func (s *Store) Close(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := rejectNestedTransaction(ctx); err != nil {
		return err
	}
	s.closeOnce.Do(func() {
		s.connector.beginClose()
		go func() {
			err := s.db.Close()
			<-s.connector.drained
			if err != nil || s.connector.closeFailed() {
				s.closeErr = domaincore.ErrStorageFailure
			} else {
				s.closeErr = s.directory.Close()
			}
			close(s.closeDone)
		}()
	})
	select {
	case <-s.closeDone:
		return s.closeErr
	default:
	}
	select {
	case <-s.closeDone:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func storageError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var code domaincore.ErrorCode
	if errors.As(err, &code) && code.Valid() {
		return code
	}
	// Only public envelope validation errors may cross the storage boundary.
	for _, code := range []error{domaincore.ErrInvalidEnvelope, domaincore.ErrUnsupportedEnvelope} {
		if errors.Is(err, code) {
			return code
		}
	}
	var se *modernsqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case 5, 6, 8, 14: // BUSY, LOCKED, READONLY, CANTOPEN.
			return domaincore.ErrStorageUnavailable
		}
	}
	return domaincore.ErrStorageFailure
}

func (s *Store) RecoveryFiles() files.RecoveryStore { return s.recoveryFiles }
