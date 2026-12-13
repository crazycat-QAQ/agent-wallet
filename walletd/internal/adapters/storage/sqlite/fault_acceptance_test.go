//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io/fs"
	"log/slog"
	modernsqlite "modernc.org/sqlite"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// All four real repository implementations participate in one public UoW.
func writeAcceptanceRecords(p storageports.TxPorts) error {
	i := repoInstance(domaincore.RoleLocal)
	if err := p.Instances().Create(p.Context(), i); err != nil {
		return err
	}
	i.State, i.OwnerPublicKeyVersion = domaincore.InstanceInitialized, 1
	i.RecordVersion = bump(i.RecordVersion)
	if err := p.Instances().CompareAndSet(p.Context(), 1, i); err != nil {
		return err
	}
	if err := p.Wallets().Create(p.Context(), repoWallet("wallet-1")); err != nil {
		return err
	}
	_, err := createIdempotentOperation(p, repoIdempotency())
	return err
}

// These faults exist only in tests. "full" asks the real SQLite pager to reject
// growth; I/O/ENOSPC are injected at the driver boundary, not on the host disk.
type diskFaultDriver struct {
	driver.Driver
	fault    error
	full     bool
	observed chan error
}

func (d diskFaultDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	p := c.(physicalConnection)
	if d.full {
		pages, err := scalar(context.Background(), p, "PRAGMA main.page_count")
		if err == nil {
			_, err = scalar(context.Background(), p, fmt.Sprintf("PRAGMA main.max_page_count=%d", pages.(int64)+2))
		}
		if err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return diskFaultConn{p, d.fault, d.observed}, nil
}

type diskFaultConn struct {
	physicalConnection
	fault    error
	observed chan error
}

func (c diskFaultConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if c.fault != nil && (strings.HasPrefix(q, "INSERT INTO main.operation_records") || q == "VACUUM main") {
		c.observed <- c.fault
		return nil, c.fault
	}
	r, err := c.physicalConnection.ExecContext(ctx, q, args)
	if err != nil {
		select {
		case c.observed <- err:
		default:
		}
	}
	return r, err
}

func TestStorageDiskFailuresRollbackPublicRepositories(t *testing.T) {
	for _, mode := range []string{"sqlite-full", "io-error", "no-space"} {
		t.Run(mode, func(t *testing.T) {
			opts := storeOptions(t)
			s := openStore(t, opts)
			initializeRepo(t, s, domaincore.RoleLocal)
			s.db.SetMaxIdleConns(0)
			observed := make(chan error, 4)
			var fault error
			if mode != "sqlite-full" {
				cause := syscall.EIO
				if mode == "no-space" {
					cause = syscall.ENOSPC
				}
				fault = &os.PathError{Op: "write", Path: "/SECRET-CANARY/storage.db", Err: cause}
			}
			s.connector.native = diskFaultDriver{s.connector.native, fault, mode == "sqlite-full", observed}
			calls := 0
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				calls++
				if err := p.Wallets().Create(p.Context(), repoWallet("rollback-wallet")); err != nil {
					return err
				}
				r, err := p.Idempotency().CreateOrGet(p.Context(), repoIdempotency())
				if err != nil {
					return err
				}
				op := repoOperation(string(r.OperationID))
				err = p.Operations().Create(p.Context(), op)
				if mode == "sqlite-full" {
					if err != nil {
						return err
					}
					op.State = domaincore.OperationRunning
					op.RecordVersion = bump(op.RecordVersion)
					if err = p.Operations().CompareAndSet(p.Context(), 1, op); err != nil {
						return err
					}
					op.State = domaincore.OperationSucceeded
					op.Result = bytes.Repeat([]byte("x"), domaincore.MaxOperationResultBytes)
					op.RecordVersion = bump(op.RecordVersion)
					err = p.Operations().CompareAndSet(p.Context(), 2, op)
				}
				checkError(t, err, domaincore.ErrStorageFailure)
				return nil // Ignoring an infrastructure failure MUST NOT commit.
			})
			checkError(t, err, domaincore.ErrStorageFailure)
			if calls != 1 || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("retry or raw diagnostic leak")
			}
			select {
			case raw := <-observed:
				if mode == "sqlite-full" {
					var se *modernsqlite.Error
					if !errors.As(raw, &se) || se.Code()&255 != 13 {
						t.Fatalf("expected real SQLITE_FULL, got %v", raw)
					}
				} else if !errors.Is(raw, fault) {
					t.Fatal("wrong injected fault")
				}
			default:
				t.Fatal("fault was never exercised")
			}
			checkError(t, s.Close(context.Background()), nil)
			s = openStore(t, opts)
			countBusiness(t, s, "instance_metadata", 1)
			for _, table := range []string{"wallet_metadata", "operation_records", "idempotency_records"} {
				countBusiness(t, s, table, 0)
			}
			checkError(t, s.IntegrityCheck(context.Background()), nil)
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				_, err := createIdempotentOperation(p, repoIdempotency())
				return err
			}), nil)
		})
	}
}

func TestStorageWriterLockRejectsBeforeCallbackAndRecovers(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		opts := storeOptions(t)
		opts.MaxOpenConns = 2
		opts.BusyTimeout = 50 * time.Millisecond
		s := openStore(t, opts)
		initializeRepo(t, s, domaincore.RoleLocal)
		blocker, err := s.db.Conn(context.Background())
		checkError(t, err, nil)
		defer blocker.Close()
		_, err = blocker.ExecContext(context.Background(), "BEGIN IMMEDIATE")
		checkError(t, err, nil)
		defer blocker.ExecContext(context.Background(), "ROLLBACK")
		ctx := context.Background()
		var cancel context.CancelFunc
		want := error(domaincore.ErrStorageUnavailable)
		if deadline {
			ctx, cancel = context.WithTimeout(ctx, 5*time.Millisecond)
			defer cancel()
			want = context.DeadlineExceeded
		}
		start := time.Now()
		err = s.WithinTransaction(ctx, func(storageports.TxPorts) error { t.Fatal("callback ran while writer was locked"); return nil })
		checkError(t, err, want)
		if time.Since(start) > 2*time.Second {
			t.Fatal("unbounded lock wait")
		}
		_, err = blocker.ExecContext(context.Background(), "ROLLBACK")
		checkError(t, err, nil)
		checkError(t, blocker.Close(), nil)
		checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.Wallets().Create(p.Context(), repoWallet("after-lock")) }), nil)
		countBusiness(t, s, "wallet_metadata", 1)
	}
}

func TestStorageCanaryAbsentFromFilesErrorsAndLogs(t *testing.T) {
	const canary = "CANARY-NOT-A-REAL-SECRET-81f5a2c0"
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	opts := backupOptions(t)
	opts.Directory.Path = filepath.Join(filepath.Dir(opts.Directory.Path), canary)
	s := openStore(t, opts)
	initializeRepo(t, s, domaincore.RoleLocal)
	reject := func(err error) {
		t.Helper()
		checkError(t, err, domaincore.ErrInvalidArgument)
		if strings.Contains(err.Error(), canary) {
			t.Fatal("canary present in public error")
		}
	}
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		w := repoWallet("/" + canary)
		reject(p.Wallets().Create(p.Context(), w))
		op := repoOperation("rejected-operation")
		op.Result = []byte(canary) // Pending operations cannot carry result material.
		reject(p.Operations().Create(p.Context(), op))
		r := repoIdempotency()
		r.Ref.Key = "/" + canary
		_, err := p.Idempotency().CreateOrGet(p.Context(), r)
		reject(err)
		// Only a canonical-request hash is passed to storage, never the body.
		r = repoIdempotency()
		r.BodyHash = sha256.Sum256([]byte(canary))
		_, err = createIdempotentOperation(p, r)
		return err
	}), nil)
	scan := func(root string) {
		t.Helper()
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err == nil && bytes.Contains(data, []byte(canary)) {
				t.Fatal("canary present in persisted bytes")
			}
			return err
		})
		checkError(t, err, nil)
	}
	wal, err := os.Stat(filepath.Join(opts.Directory.Path, "walletd.db-wal"))
	if err != nil || wal.Size() == 0 {
		t.Fatalf("test did not exercise live WAL: %v", err)
	}
	scan(opts.Directory.Path)
	_, err = s.Backup(context.Background())
	checkError(t, err, nil)
	scan(opts.BackupDirectory)
	checkError(t, s.Close(context.Background()), nil)
	scan(opts.Directory.Path)
	if strings.Contains(logs.String(), canary) {
		t.Fatal("canary/path present in logs")
	}
}
