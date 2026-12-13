//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func backupOptions(t *testing.T) Options {
	opts := storeOptions(t)
	opts.BackupDirectory = filepath.Join(filepath.Dir(opts.Directory.Path), "backups ?#%")
	return opts
}

func backupReadOnly(t *testing.T, path string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = url.Values{"mode": {"ro"}, "immutable": {"1"}, "_pragma": {"trusted_schema(0)"}}.Encode()
	db, err := sql.Open(driverName, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestBackupIncludesWALAndExcludesUncommittedWriter(t *testing.T) {
	opts := backupOptions(t)
	s := openStore(t, opts) // Default pool size one; maintenance must not wait on it.
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, err := createIdempotentOperation(p, repoIdempotency())
		return err
	}), nil)
	w, err := os.Stat(filepath.Join(opts.Directory.Path, "walletd.db-wal"))
	if err != nil || w.Size() == 0 {
		t.Fatalf("expected committed WAL: %v", err)
	}
	started, release, done := make(chan struct{}), make(chan struct{}, 1), make(chan error, 1)
	defer close(release)
	go func() {
		done <- s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			err := p.Wallets().Create(p.Context(), repoWallet("later-wallet"))
			close(started)
			if err != nil {
				return err
			}
			<-release
			return nil
		})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	id, err := s.Backup(ctx)
	checkError(t, err, nil)
	release <- struct{}{}
	checkError(t, <-done, nil)
	if id == "" {
		t.Fatal("missing backup ID")
	}
	dir := filepath.Join(opts.BackupDirectory, string(id))
	path := filepath.Join(dir, localfs.DatabaseFileName)
	for _, p := range []string{opts.BackupDirectory, dir} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("unsafe backup directory: %v", err)
		}
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("unsafe backup file: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != localfs.DatabaseFileName {
		t.Fatal("snapshot needs sidecars")
	}
	checkError(t, inspectSnapshot(context.Background(), path, expectedSchemaVersion), nil)
	// Restore verification uses an isolated copy of the CLOSED snapshot, never
	// activates a running Store or authorizes old wallets to sign.
	restored := filepath.Join(t.TempDir(), "restored.db")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restored, data, 0600); err != nil {
		t.Fatal(err)
	}
	db := backupReadOnly(t, restored)
	for table, want := range map[string]int{"instance_metadata": 1, "operation_records": 1, "idempotency_records": 1, "wallet_metadata": 0} {
		var got int
		checkError(t, db.QueryRow("SELECT count(*) FROM "+table).Scan(&got), nil)
		if got != want {
			t.Fatalf("snapshot %s count=%d want=%d", table, got, want)
		}
	}
	checkError(t, inspectSnapshot(context.Background(), restored, expectedSchemaVersion), nil)
	second, err := s.Backup(context.Background())
	checkError(t, err, nil)
	if second == id {
		t.Fatal("backup reused existing ID")
	}
	newDB := backupReadOnly(t, filepath.Join(opts.BackupDirectory, string(second), localfs.DatabaseFileName))
	var count int
	checkError(t, newDB.QueryRow("SELECT count(*) FROM wallet_metadata").Scan(&count), nil)
	if count != 1 {
		t.Fatal("second backup missed committed writer")
	}
	again, err := os.ReadFile(path)
	if err != nil || string(again) != string(data) {
		t.Fatal("existing snapshot changed")
	}
}

func TestBackupPreconditions(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	id, err := s.Backup(context.Background())
	checkError(t, err, domaincore.ErrStorageConfiguration)
	if id != "" {
		t.Fatal("disabled backup returned ID")
	}
	_, err = s.Backup(nil)
	checkError(t, err, domaincore.ErrInvalidArgument)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = s.Backup(ctx)
	checkError(t, err, context.Canceled)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, err := s.Backup(p.Context())
		checkError(t, err, domaincore.ErrNestedTransaction)
		return nil
	}), domaincore.ErrNestedTransaction)
	checkError(t, s.Close(context.Background()), nil)
	_, err = s.Backup(context.Background())
	checkError(t, err, domaincore.ErrStorageClosed)
	for _, path := range []string{"relative", opts.Directory.Path, filepath.Join(opts.Directory.Path, "backups")} {
		opts.BackupDirectory = path
		_, err := Open(context.Background(), opts)
		checkError(t, err, domaincore.ErrInvalidArgument)
	}
}

type backupFaultDriver struct {
	driver.Driver
	action func(context.Context, string) error
	after  bool
}

func (d backupFaultDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	return backupFaultConn{c.(physicalConnection), d.action, d.after}, nil
}

type backupFaultConn struct {
	physicalConnection
	action func(context.Context, string) error
	after  bool
}

func (c backupFaultConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if q != "VACUUM main INTO ?" {
		return c.physicalConnection.ExecContext(ctx, q, args)
	}
	if !c.after {
		return nil, c.action(ctx, args[0].Value.(string))
	}
	r, err := c.physicalConnection.ExecContext(ctx, q, args)
	if err != nil {
		return nil, err
	}
	return r, c.action(ctx, args[0].Value.(string))
}

func TestBackupFaultsNeverPublishIncompleteSnapshot(t *testing.T) {
	for _, mode := range []string{"query-error", "corrupt-output", "canceled", "io-error", "no-space"} {
		t.Run(mode, func(t *testing.T) {
			opts := backupOptions(t)
			s := openStore(t, opts)
			initializeRepo(t, s, domaincore.RoleLocal)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.connector.native = backupFaultDriver{s.connector.native, func(_ context.Context, path string) error {
				switch mode {
				case "io-error":
					return &os.PathError{Op: "write", Path: "/SECRET-CANARY/backup.db", Err: syscall.EIO}
				case "no-space":
					return &os.PathError{Op: "write", Path: "/SECRET-CANARY/backup.db", Err: syscall.ENOSPC}
				case "corrupt-output":
					return os.WriteFile(path, []byte("not a database"), 0600)
				case "canceled":
					cancel()
					return nil
				default:
					return errors.New("SECRET-CANARY-backup")
				}
			}, mode != "query-error"}
			id, err := s.Backup(ctx)
			want := error(domaincore.ErrStorageFailure)
			if mode == "canceled" {
				want = context.Canceled
			}
			checkError(t, err, want)
			if id == "" || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("missing reconciliation ID or raw error")
			}
			if _, err := os.Stat(filepath.Join(opts.BackupDirectory, string(id))); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed snapshot published")
			}
			if _, err := os.Stat(filepath.Join(opts.BackupDirectory, ".partial-"+string(id))); err != nil {
				t.Fatal("missing staging evidence")
			}
			countBusiness(t, s, "instance_metadata", 1)
		})
	}
}

func TestBackupCloseWaitsAndPreventsPublication(t *testing.T) {
	opts := backupOptions(t)
	s := openStore(t, opts)
	started, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	s.connector.native = backupFaultDriver{s.connector.native, func(ctx context.Context, _ string) error {
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, true}
	done := make(chan error, 1)
	go func() { _, err := s.Backup(context.Background()); done <- err }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not start")
	}
	checkError(t, s.Health(context.Background()), domaincore.ErrStorageUnavailable)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	checkError(t, s.Close(ctx), context.DeadlineExceeded)
	_, err := localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, domaincore.ErrDataDirectoryInUse)
	release <- struct{}{}
	checkError(t, <-done, domaincore.ErrStorageClosed)
	checkError(t, s.Close(context.Background()), nil)
	entries, err := os.ReadDir(opts.BackupDirectory)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".partial-") {
		t.Fatal("closing backup published")
	}
}
