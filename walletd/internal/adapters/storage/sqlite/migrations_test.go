//go:build linux || darwin

package sqlite

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	bundled "github.com/crazycat-QAQ/agent-wallet/walletd/migrations"
	"io/fs"
	modernsqlite "modernc.org/sqlite"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// Framework-only catalogue for synthetic upgrade/fault scenarios. Business
// migrations have separate real-catalogue tests in schema_test.go.
func migrationFiles(t *testing.T) fstest.MapFS {
	t.Helper()
	const ddl = `CREATE TABLE schema_migrations (
 version INTEGER PRIMARY KEY CHECK (version BETWEEN 1 AND 9999),
 name TEXT NOT NULL UNIQUE,
 checksum BLOB NOT NULL CHECK (length(checksum) = 32),
 applied_at TEXT NOT NULL
) STRICT;`
	return fstest.MapFS{"0001_migration_history.sql": {Data: []byte(ddl)}}
}

func TestInitialCatalogRejectsDestructiveChanges(t *testing.T) {
	const name = "0001_baseline.sql"
	raw, err := fs.ReadFile(bundled.Files(), name)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"DROP INDEX mpc_busy_wallet;", "DROP TABLE mpc_sessions;", "COMMIT;"} {
		files := fstest.MapFS{name: {Data: []byte(string(raw) + "\n" + bad)}}
		if _, e := loadMigrations(files); !errors.Is(e, domaincore.ErrMigrationSource) {
			t.Fatal("accepted destructive change", e)
		}
	}
}

func testCatalog(t *testing.T, files fstest.MapFS) []migration {
	t.Helper()
	c, err := loadMigrations(files)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openCatalog(t *testing.T, opts Options, catalog []migration) *Store {
	t.Helper()
	s, err := openWithMigrations(context.Background(), opts, catalog, &modernsqlite.Driver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestFrameworkHistoryAndRetry(t *testing.T) {
	s := openCatalog(t, storeOptions(t), testCatalog(t, migrationFiles(t)))
	var version int
	var name, applied string
	var checksum []byte
	if err := s.db.QueryRow("SELECT version,name,checksum,applied_at FROM schema_migrations").Scan(&version, &name, &checksum, &applied); err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(migrationFiles(t), name)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if version != 1 || string(checksum) != string(sum[:]) {
		t.Fatal("wrong embedded history")
	}
	checkError(t, s.Migrate(context.Background()), nil)
	var count, head int
	var after string
	if err := s.db.QueryRow("SELECT count(*),applied_at FROM schema_migrations").Scan(&count, &after); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&head); err != nil {
		t.Fatal(err)
	}
	if count != 1 || head != 1 || after != applied {
		t.Fatal("retry rewrote migration history")
	}
}

func TestMigrationBatchRollsBackAndRetries(t *testing.T) {
	s := openCatalog(t, storeOptions(t), testCatalog(t, migrationFiles(t)))
	files := migrationFiles(t)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE fixture(value INTEGER); INSERT INTO fixture VALUES(7);")}
	files["0003_fixture.sql"] = &fstest.MapFile{Data: []byte("INSERT INTO fixture VALUES(8); SELECT missing_column FROM fixture;")}
	s.migrations = testCatalog(t, files)
	checkError(t, s.Migrate(context.Background()), domaincore.ErrMigrationFailed)
	var count, head int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='fixture'").Scan(&count); err != nil || count != 0 {
		t.Fatal("failed batch left schema")
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&head); err != nil || head != 1 {
		t.Fatal("failed batch advanced head")
	}
	if err := s.db.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 1 {
		t.Fatal("failed batch wrote history")
	}
	files["0003_fixture.sql"] = &fstest.MapFile{Data: []byte("INSERT INTO fixture VALUES(8);")}
	s.migrations = testCatalog(t, files)
	checkError(t, s.Migrate(context.Background()), nil)
	checkError(t, s.Migrate(context.Background()), nil)
	if err := s.db.QueryRow("SELECT count(*) FROM fixture").Scan(&count); err != nil || count != 2 {
		t.Fatalf("retry duplicated data: %d %v", count, err)
	}
}

func TestTemporaryTableCannotShadowMigrationHistory(t *testing.T) {
	opts := storeOptions(t)
	files := migrationFiles(t)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TEMP TABLE schema_migrations(dummy INTEGER); CREATE TABLE fixture(value INTEGER);")}
	catalog := testCatalog(t, files)
	s := openCatalog(t, opts, catalog)
	checkError(t, s.Close(context.Background()), nil)
	s = openCatalog(t, opts, catalog)
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM main.schema_migrations").Scan(&count); err != nil || count != 2 {
		t.Fatal("history was written to temporary schema")
	}
}

func TestMigrationHistoryRejection(t *testing.T) {
	for _, tt := range []struct {
		name, sql string
		want      error
	}{
		{"checksum", "UPDATE schema_migrations SET checksum=zeroblob(32)", domaincore.ErrMigrationChecksum},
		{"renamed", "UPDATE schema_migrations SET name='0001_other.sql'", domaincore.ErrMigrationHistory},
		{"missing row", "DELETE FROM schema_migrations", domaincore.ErrMigrationHistory},
		{"missing table", "DROP TABLE schema_migrations", domaincore.ErrMigrationHistory},
		{"newer head", "PRAGMA user_version=99", domaincore.ErrSchemaTooNew},
		{"negative head", "PRAGMA user_version=-1", domaincore.ErrMigrationHistory},
		{"zero head", "PRAGMA user_version=0", domaincore.ErrMigrationHistory},
		{"bad timestamp", "UPDATE schema_migrations SET applied_at='invalid'", domaincore.ErrMigrationHistory},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := storeOptions(t)
			s := openStore(t, opts)
			if _, err := s.db.Exec(tt.sql); err != nil {
				t.Fatal(err)
			}
			checkError(t, s.Close(context.Background()), nil)
			_, err := Open(context.Background(), opts)
			checkError(t, err, tt.want)
			d, err := localfs.Acquire(context.Background(), opts.Directory)
			checkError(t, err, nil)
			if d != nil {
				_ = d.Close()
			}
		})
	}
}

func TestChangedAppliedScriptRejectedBeforeUpgrade(t *testing.T) {
	opts := storeOptions(t)
	s := openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
	checkError(t, s.Close(context.Background()), nil)
	files := migrationFiles(t)
	files["0001_migration_history.sql"].Data = append(files["0001_migration_history.sql"].Data, []byte("\n-- changed\n")...)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE should_not_exist(id INTEGER);")}
	_, err := openWithMigrations(context.Background(), opts, testCatalog(t, files), &modernsqlite.Driver{})
	checkError(t, err, domaincore.ErrMigrationChecksum)
	s = openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='should_not_exist'").Scan(&count); err != nil || count != 0 {
		t.Fatal("upgrade ran before history validation")
	}
}

func TestMigrationSourceValidation(t *testing.T) {
	for _, files := range []fstest.MapFS{
		{}, {"0002_gap.sql": {Data: []byte("SELECT 1;")}},
		{"0001_a.sql": {Data: []byte("SELECT 1;")}, "0001_b.sql": {Data: []byte("SELECT 2;")}},
		{"bad.sql": {Data: []byte("SELECT 1;")}},
		{"0001_empty.sql": {Data: []byte("-- comment only")}},
		{"0001_large.sql": {Data: []byte(strings.Repeat("x", (1<<20)+1))}},
		{"0001_null.sql": {Data: []byte("SELECT 1;\x00")}},
	} {
		_, err := loadMigrations(files)
		checkError(t, err, domaincore.ErrMigrationSource)
	}
	for _, sql := range []string{"COMMIT;", "\ufeffEND TRANSACTION;", "\fEND;", "BEGIN; SELECT 1;", "SAVEPOINT a;", "PRAGMA user_version=5;", "ATTACH 'x' AS y;", "DROP TABLE x;", "DELETE FROM x;", "VACUUM;", "SELECT 'unterminated", "/* unterminated", "CREATE TRIGGER x AFTER INSERT ON y BEGIN SELECT 1; END;"} {
		checkError(t, checkMigrationSQL(sql), domaincore.ErrMigrationSource)
	}
	for _, sql := range []string{"-- COMMIT\n SELECT 'DROP; END', \"BEGIN\";", "SELECT CASE WHEN 1 THEN 'yes' ELSE 'no' END;", "CREATE TABLE child(id INTEGER REFERENCES parent(id) ON DELETE RESTRICT);", "INSERT INTO x VALUES('it''s; COMMIT');"} {
		checkError(t, checkMigrationSQL(sql), nil)
	}
}

func TestUnmanagedDatabaseIsNotAdopted(t *testing.T) {
	opts := storeOptions(t)
	s := openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
	// '_' must be a literal prefix character, not a LIKE wildcard that would
	// accidentally hide an unmanaged table such as sqliteXforeign.
	if _, err := s.db.Exec("DROP TABLE schema_migrations; PRAGMA user_version=0; CREATE TABLE sqliteXforeign(id INTEGER);"); err != nil {
		t.Fatal(err)
	}
	checkError(t, s.Close(context.Background()), nil)
	_, err := Open(context.Background(), opts)
	checkError(t, err, domaincore.ErrMigrationHistory)
}

func TestCancellationRollsBackActiveMigration(t *testing.T) {
	s := openCatalog(t, storeOptions(t), testCatalog(t, migrationFiles(t)))
	s.db.SetMaxIdleConns(0)
	started, release := make(chan struct{}), make(chan struct{})
	drv := &modernsqlite.Driver{}
	drv.RegisterScalarFunction("migration_pause", 0, func(*modernsqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		close(started)
		<-release
		return int64(1), nil
	})
	s.connector.native = drv
	files := migrationFiles(t)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE cancelled_fixture(value INTEGER); INSERT INTO cancelled_fixture VALUES(1); SELECT migration_pause();")}
	s.migrations = testCatalog(t, files)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Migrate(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("migration did not start")
	}
	cancel()
	close(release)
	select {
	case err := <-done:
		checkError(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled migration did not stop")
	}
	var count, head int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='cancelled_fixture'").Scan(&count); err != nil || count != 0 {
		t.Fatal("cancelled migration left schema")
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&head); err != nil || head != 1 {
		t.Fatal("cancelled migration advanced version")
	}
}

func FuzzMigrationSQLGuard(f *testing.F) {
	for _, seed := range []string{"CREATE TABLE x(id INTEGER);", "SELECT 'it''s; COMMIT';", "\ufeffEND;", "/* incomplete", "SELECT CASE WHEN 1 THEN 1 END;"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if err := checkMigrationSQL(input); err != nil && err != domaincore.ErrMigrationSource {
			t.Fatal("unstable guard error")
		}
	})
}

func TestConcurrentMigrationAndCancellation(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 3
	s := openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
	files := migrationFiles(t)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE fixture(value INTEGER); INSERT INTO fixture VALUES(1);")}
	s.migrations = testCatalog(t, files)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checkError(t, s.Migrate(ctx), context.Canceled)
	var wg sync.WaitGroup
	results := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- s.Migrate(context.Background()) }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		checkError(t, err, nil)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM fixture").Scan(&count); err != nil || count != 1 {
		t.Fatal("concurrent migration duplicated data")
	}
}

// The native transaction really commits before the injected lost-ack error.
type commitAckDriver struct{ driver.Driver }

func (d commitAckDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	return commitAckConnection{c.(physicalConnection)}, nil
}

type commitAckConnection struct{ physicalConnection }

func (c commitAckConnection) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.physicalConnection.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return commitAckTx{tx}, nil
}

type commitAckTx struct{ driver.Tx }

func (t commitAckTx) Commit() error {
	if err := t.Tx.Commit(); err != nil {
		return err
	}
	return errors.New("SECRET-CANARY-lost-ack")
}

func TestUnknownMigrationCommitReconcilesOnReopen(t *testing.T) {
	opts := storeOptions(t)
	catalog := testCatalog(t, migrationFiles(t))
	_, err := openWithMigrations(context.Background(), opts, catalog, commitAckDriver{&modernsqlite.Driver{}})
	checkError(t, err, domaincore.ErrCommitUnknown)
	s := openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 1 {
		t.Fatal("unknown commit reran migration")
	}
}

func TestMigrationProcessHelper(t *testing.T) {
	path := os.Getenv("WALLETD_MIGRATION_HELPER_PATH")
	if path == "" {
		return
	}
	phase := os.Getenv("WALLETD_MIGRATION_HELPER_PHASE")
	files := migrationFiles(t)
	script := "CREATE TABLE fixture(value INTEGER); INSERT INTO fixture VALUES(7);"
	drv := &modernsqlite.Driver{}
	if phase == "before" {
		script += " SELECT migration_pause();"
		drv.RegisterScalarFunction("migration_pause", 0, func(*modernsqlite.FunctionContext, []driver.Value) (driver.Value, error) {
			fmt.Println("READY")
			_, _ = os.Stdin.Read(make([]byte, 1))
			return int64(1), nil
		})
	}
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte(script)}
	s, err := openWithMigrations(context.Background(), Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}}, testCatalog(t, files), drv)
	if err != nil {
		fmt.Println(err)
		os.Exit(17)
	}
	if phase == "after" {
		fmt.Println("READY")
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
	_ = s.Close(context.Background())
	os.Exit(0)
}

func TestMigrationKillRecovery(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			opts := storeOptions(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMigrationProcessHelper$")
			cmd.Dir = t.TempDir() // Scripts must work without the repository as cwd.
			cmd.Env = append(os.Environ(), "WALLETD_MIGRATION_HELPER_PATH="+opts.Directory.Path, "WALLETD_MIGRATION_HELPER_PHASE="+phase)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "READY\n" {
				t.Fatalf("helper: %q %v", line, err)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			files := migrationFiles(t)
			script := "CREATE TABLE fixture(value INTEGER); INSERT INTO fixture VALUES(7);"
			if phase == "before" {
				script += " SELECT migration_pause();"
			}
			files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte(script)}
			drv := &modernsqlite.Driver{}
			drv.RegisterScalarFunction("migration_pause", 0, func(*modernsqlite.FunctionContext, []driver.Value) (driver.Value, error) { return int64(1), nil })
			s, err := openWithMigrations(ctx, opts, testCatalog(t, files), drv)
			checkError(t, err, nil)
			defer s.Close(context.Background())
			var count, head int
			if err := s.db.QueryRow("SELECT count(*) FROM fixture").Scan(&count); err != nil || count != 1 {
				t.Fatalf("recovery duplicated/lost effect: %d %v", count, err)
			}
			if err := s.db.QueryRow("PRAGMA user_version").Scan(&head); err != nil || head != 2 {
				t.Fatal("recovery head mismatch")
			}
		})
	}
}

func TestUpgradeRequiresPublishedOldHead(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	files := migrationFiles(t)
	old := openCatalog(t, opts, testCatalog(t, files))
	checkError(t, old.Close(ctx), nil)
	files["0002_fixture.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE fixture(value INTEGER);")}
	catalog := testCatalog(t, files)
	root := opts.Directory.Path + ".migration-backups"
	if err := os.WriteFile(root, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := openWithMigrations(ctx, opts, catalog, &modernsqlite.Driver{})
	if !errors.Is(err, domaincore.ErrMigrationRequired) {
		t.Fatal(err)
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	opts.Directory.ExistingOnly = true
	s := openCatalog(t, opts, catalog)
	checkError(t, s.Health(ctx), nil)
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	checkError(t, inspectSnapshot(ctx, filepath.Join(root, entries[0].Name(), localfs.DatabaseFileName), 1), nil)
	checkError(t, s.Migrate(ctx), nil)
	entries, err = os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
}
