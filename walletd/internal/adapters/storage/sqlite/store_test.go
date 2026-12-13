//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	modernsqlite "modernc.org/sqlite"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func storeOptions(t *testing.T) Options {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Options{Directory: localfs.Options{Path: filepath.Join(parent, "instance"), DevelopmentMode: true}}
}

func openStore(t *testing.T, opts Options) *Store {
	t.Helper()
	s, err := Open(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return s
}

// Reopening a database must leave both the recorded baseline and the
// application data intact. Compare the timestamp too, so a replay of the
// same DDL and checksum cannot masquerade as an unchanged history.
func reopenBaselineStore(t *testing.T, initial *Store, opts Options) *Store {
	t.Helper()
	history := func(s *Store) (string, string) {
		t.Helper()
		var version int
		checkError(t, s.db.QueryRow("PRAGMA user_version").Scan(&version), nil)
		if version != expectedSchemaVersion {
			t.Fatalf("unexpected database version %d", version)
		}
		var digest, applied string
		checkError(t, s.db.QueryRow("SELECT hex(checksum),applied_at FROM schema_migrations WHERE version=1 AND name='0001_baseline.sql'").Scan(&digest, &applied), nil)
		if len(digest) != 64 || applied == "" {
			t.Fatal("missing baseline checksum or application time")
		}
		return digest, applied
	}
	digest, applied := history(initial)
	checkError(t, initial.Close(context.Background()), nil)
	current := openStore(t, opts)
	if got, at := history(current); got != digest || at != applied {
		t.Fatal("reopen rewrote the schema baseline")
	}
	return current
}

func checkError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func checkConnection(t *testing.T, c *sql.Conn, busy int) {
	t.Helper()
	ctx := context.Background()
	var journal string
	if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		t.Fatalf("journal mode: %q %v", journal, err)
	}
	for name, want := range map[string]int{"secure_delete": 1, "synchronous": 2, "foreign_keys": 1, "trusted_schema": 0, "busy_timeout": busy, "read_uncommitted": 0, "writable_schema": 0, "temp_store": 2} {
		var got int
		if err := c.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: %d %v", name, got, err)
		}
	}
	_, err := c.ExecContext(ctx, "SELECT load_extension(NULL)")
	if err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("extension loading not disabled: %v", err)
	}
}

func TestOpenConfiguresEveryConnection(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 3
	opts.BusyTimeout = 123 * time.Millisecond
	s := openStore(t, opts)
	var connections []*sql.Conn
	defer func() {
		for _, c := range connections {
			_ = c.Close()
		}
	}()
	for i := 0; i < 3; i++ {
		c, err := s.db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, c)
		checkConnection(t, c, 123)
	}
	if s.db.Stats().OpenConnections != 3 {
		t.Fatal("test did not create three physical connections")
	}
	// Check the complete application schema and the maintenance tables by name.
	var tables, maintenance int
	err := connections[0].QueryRowContext(context.Background(), `SELECT count(*), count(*) FILTER (WHERE name IN ('async_mpc_confirmations','protector_cleanup','inbox_delivery_order','local_unlock_expiry','mpc_running_times'))
 FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name!='schema_migrations'`).Scan(&tables, &maintenance)
	if err != nil || tables != 131 || maintenance != 5 {
		t.Fatalf("v%d business schema: tables=%d maintenance=%d err=%v", expectedSchemaVersion, tables, maintenance, err)
	}
	checkError(t, s.directory.Verify(context.Background()), nil)
}

func TestSecureDeleteOnExistingDatabaseAndRecycledConnections(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 1
	ctx := context.Background()
	legacy := openStore(t, opts)
	// Keep the same physical connection until the old-setting write commits.
	c, err := legacy.db.Conn(ctx)
	checkError(t, err, nil)
	for _, query := range []string{"PRAGMA secure_delete=OFF", "CREATE TABLE legacy_sample(id INTEGER PRIMARY KEY)", "INSERT INTO legacy_sample VALUES(9)"} {
		_, err = c.ExecContext(ctx, query)
		checkError(t, err, nil)
	}
	checkError(t, c.Close(), nil)
	checkError(t, legacy.Close(ctx), nil)

	reopened := openStore(t, opts)
	c, err = reopened.db.Conn(ctx)
	checkError(t, err, nil)
	checkConnection(t, c, 5000)
	var id int
	checkError(t, c.QueryRowContext(ctx, "SELECT id FROM legacy_sample").Scan(&id), nil)
	if id != 9 {
		t.Fatalf("lost legacy record: %d", id)
	}
	_, err = c.ExecContext(ctx, "PRAGMA secure_delete=OFF")
	checkError(t, err, nil)
	checkError(t, c.Close(), nil)
	c, err = reopened.db.Conn(ctx)
	checkError(t, err, nil)
	defer c.Close()
	checkConnection(t, c, 5000)
}

func TestForeignKeysAndPoolReplacement(t *testing.T) {
	s := openStore(t, storeOptions(t))
	ctx := context.Background()
	for _, q := range []string{"CREATE TABLE test_parent(id INTEGER PRIMARY KEY)", "CREATE TABLE test_child(parent_id INTEGER REFERENCES test_parent(id))"} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO test_child VALUES(99)"); err == nil {
		t.Fatal("foreign key violation accepted")
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var old any
	if err := c.Raw(func(raw any) error { old = raw; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	c, err = s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Raw(func(raw any) error {
		if raw == old {
			t.Fatal("unsafe pooled connection was reused")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	checkConnection(t, c, 5000)
}

func TestCloseRetainsDirectoryUntilBorrowedConnectionCloses(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	c, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	checkError(t, s.Close(ctx), context.DeadlineExceeded)
	checkError(t, s.Verify(context.Background()), domaincore.ErrStorageClosed)
	_, err = localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, domaincore.ErrDataDirectoryInUse)
	_ = c.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	checkError(t, s.Close(ctx2), nil)
	d, err := localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, nil)
	if d != nil {
		_ = d.Close()
	}
	checkError(t, s.Close(ctx2), nil)
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	checkError(t, s.Close(cancelled), nil) // Already complete: no waiting remains.
	var zero Store
	checkError(t, zero.Close(ctx2), nil)
	checkError(t, zero.Verify(ctx2), domaincore.ErrStorageClosed)
}

func TestPragmaVerificationRejectsSilentNoopAndMismatch(t *testing.T) {
	native := &modernsqlite.Driver{}
	raw, err := native.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := raw.(physicalConnection)
	_, err = c.ExecContext(context.Background(), "PRAGMA foregin_keys=ON", nil)
	checkError(t, err, nil)
	checkError(t, verifyPragma(context.Background(), c, pragmaSetting{"foregin_keys", "", int64(1)}), domaincore.ErrStorageConfiguration)
	checkError(t, verifyPragma(context.Background(), c, pragmaSetting{"foreign_keys", "", int64(1)}), domaincore.ErrStorageConfiguration)
	checkError(t, configureConnection(context.Background(), c, 5000), domaincore.ErrStorageConfiguration) // memory cannot become WAL.
}

func TestBusyWriteHonorsCancellation(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 2
	opts.BusyTimeout = 200 * time.Millisecond
	s := openStore(t, opts)
	ctx := context.Background()
	one, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	two, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer two.Close()
	if _, err = one.ExecContext(ctx, "CREATE TABLE test_busy(id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if _, err = one.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer one.ExecContext(ctx, "ROLLBACK")
	limited, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = two.ExecContext(limited, "INSERT INTO test_busy VALUES(1)")
	checkError(t, storageError(limited, err), context.DeadlineExceeded)
	if time.Since(start) > 2*time.Second {
		t.Fatal("busy wait was not bounded")
	}
	var count int
	if err := one.QueryRowContext(ctx, "SELECT count(*) FROM test_busy").Scan(&count); err != nil || count != 0 {
		t.Fatal("cancelled write took effect")
	}
}

type failingCloseDriver struct{ driver.Driver }

func (d failingCloseDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	return failingCloseConnection{c.(physicalConnection)}, nil
}

type failingCloseConnection struct{ physicalConnection }

func (c failingCloseConnection) Close() error {
	_ = c.physicalConnection.Close()
	return errors.New("SECRET-CANARY-close-error")
}

func TestUncertainNativeCloseKeepsLock(t *testing.T) {
	opts := storeOptions(t)
	s, err := Open(context.Background(), opts)
	checkError(t, err, nil)
	t.Cleanup(func() { _ = s.directory.Close() }) // Test fake really closes the driver before returning its injected error.
	s.db.SetMaxIdleConns(0)
	s.connector.native = failingCloseDriver{s.connector.native}
	checkError(t, s.Verify(context.Background()), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	checkError(t, s.Close(ctx), domaincore.ErrStorageFailure)
	_, err = localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, domaincore.ErrDataDirectoryInUse)
}

func TestOpenRejectsInvalidOptionsAndKeepsErrorsSafe(t *testing.T) {
	for _, edit := range []func(*Options){
		func(o *Options) { o.MaxOpenConns = -1 }, func(o *Options) { o.MaxOpenConns = 9 },
		func(o *Options) { o.BusyTimeout = -time.Second }, func(o *Options) { o.BusyTimeout = time.Nanosecond }, func(o *Options) { o.BusyTimeout = 6 * time.Second },
	} {
		opts := storeOptions(t)
		edit(&opts)
		_, err := Open(context.Background(), opts)
		checkError(t, err, domaincore.ErrInvalidArgument)
		if _, err := os.Stat(opts.Directory.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid options created files")
		}
	}
	opts := storeOptions(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Open(ctx, opts)
	checkError(t, err, context.Canceled)
	if _, err := os.Stat(opts.Directory.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled open created files")
	}
	if err := os.Mkdir(opts.Directory.Path, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.Directory.Path, localfs.DatabaseFileName)
	if err := os.WriteFile(path, []byte("SECRET-CANARY-corrupt-database"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(context.Background(), opts)
	if err == nil || strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), opts.Directory.Path) {
		t.Fatalf("unsafe error: %v", err)
	}
	d, err := localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, nil)
	if d != nil {
		_ = d.Close()
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "SECRET-CANARY-corrupt-database" {
		t.Fatal("corrupt database was overwritten")
	}
}

func TestFilenameEscapingAndReopen(t *testing.T) {
	opts := storeOptions(t)
	opts.Directory.Path += "?mode=memory&_pragma=foreign_keys(0)#%测试"
	s := openStore(t, opts)
	checkError(t, s.Verify(context.Background()), nil)
	if _, err := s.db.Exec("CREATE TABLE test_persist(value TEXT); INSERT INTO test_persist VALUES('persisted')"); err != nil {
		t.Fatal(err)
	}
	checkError(t, s.Close(context.Background()), nil)
	s2 := openStore(t, opts)
	var value string
	if err := s2.db.QueryRow("SELECT value FROM test_persist").Scan(&value); err != nil || value != "persisted" {
		t.Fatalf("reopen: %q %v", value, err)
	}
	var seq int
	var name, path string
	if err := s2.db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(opts.Directory.Path, localfs.DatabaseFileName) {
		t.Fatalf("wrong database file: %q", path)
	}
}

func TestMissingDatabaseIsNotRecreatedOnReconnect(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	s.db.SetMaxIdleConns(0) // Close native connections before deleting the test fixture.
	path := filepath.Join(opts.Directory.Path, localfs.DatabaseFileName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	checkError(t, s.Verify(context.Background()), domaincore.ErrUnsafeDataDirectory)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reconnect recreated a missing database")
	}
}

func TestPermissiveUmaskHelper(t *testing.T) {
	path := os.Getenv("WALLETD_SQLITE_UMASK_HELPER_PATH")
	if path == "" {
		return
	}
	unix.Umask(0) // Isolated child only; never mutate the test runner/server umask.
	s, err := Open(context.Background(), Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
	if err != nil {
		fmt.Println(err)
		os.Exit(17)
	}
	if _, err = s.db.Exec("CREATE TABLE test_permissions(id INTEGER)"); err != nil {
		fmt.Println("write failed")
		os.Exit(18)
	}
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal", localfs.DatabaseFileName + "-shm"} {
		st, err := os.Stat(filepath.Join(path, name))
		if err != nil || st.Mode().Perm() != 0600 {
			fmt.Println("unsafe mode")
			os.Exit(19)
		}
	}
	if err := s.Close(context.Background()); err != nil {
		os.Exit(20)
	}
	os.Exit(0)
}

func TestFilesRemainPrivateWithPermissiveUmask(t *testing.T) {
	opts := storeOptions(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPermissiveUmaskHelper$")
	cmd.Env = append(os.Environ(), "WALLETD_SQLITE_UMASK_HELPER_PATH="+opts.Directory.Path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("permission helper: %v %s", err, out)
	}
}

// A controllable open checks shutdown ordering without timing-dependent races.
type blockingDriver struct {
	driver.Driver
	entered, release chan struct{}
	once             sync.Once
}

func (d *blockingDriver) Open(dsn string) (driver.Conn, error) {
	d.once.Do(func() { close(d.entered) })
	<-d.release
	return d.Driver.Open(dsn)
}

func TestShutdownWaitsForOpeningConnection(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	s.db.SetMaxIdleConns(0)
	fake := &blockingDriver{Driver: s.connector.native, entered: make(chan struct{}), release: make(chan struct{})}
	s.connector.native = fake
	finished := make(chan error, 1)
	go func() {
		c, err := s.db.Conn(context.Background())
		if c != nil {
			_ = c.Close()
		}
		finished <- err
	}()
	select {
	case <-fake.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("open not started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	checkError(t, s.Close(ctx), context.DeadlineExceeded)
	_, err := localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, domaincore.ErrDataDirectoryInUse)
	close(fake.release)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("open did not finish")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	checkError(t, s.Close(ctx2), nil)
}

func TestDirectorySnapshotWaitsForNativeSidecarInitialization(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	c := s.connector
	c.ioMu.Lock()
	held := true
	defer func() {
		if held {
			c.ioMu.Unlock()
		}
	}()
	path := filepath.Join(opts.Directory.Path, localfs.DatabaseFileName+"-journal")
	checkError(t, os.WriteFile(path, []byte("initializing"), 0600), nil)
	defer os.Remove(path)
	checkError(t, os.Chmod(path, 0644), nil)
	// The unchanged guard really rejects this transient initialization snapshot.
	checkError(t, s.directory.Verify(context.Background()), domaincore.ErrUnsafeDataDirectory)
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() { close(entered); done <- c.verifyDirectory(context.Background()) }()
	<-entered
	select {
	case e := <-done:
		t.Fatal("directory check bypassed native IO barrier", e)
	case <-time.After(20 * time.Millisecond):
	}
	checkError(t, os.Remove(path), nil)
	c.ioMu.Unlock()
	held = false
	select {
	case e := <-done:
		checkError(t, e, nil)
	case <-time.After(time.Second):
		t.Fatal("directory check did not resume")
	}
}
