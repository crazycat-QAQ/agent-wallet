//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	bundled "github.com/crazycat-QAQ/agent-wallet/walletd/migrations"
	"io/fs"
	"maps"
	modernsqlite "modernc.org/sqlite"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const schemaTime = "2026-09-15T00:00:00.000000000Z"

type fixtureExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

const expectedSchemaVersion = 1

// Build deterministic inserts so constraint failures are reproducible.
func insertFixture(db fixtureExecutor, table string, row map[string]any) error {
	keys := make([]string, 0, len(row))
	for k := range row {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := make([]any, len(keys))
	marks := make([]string, len(keys))
	for i, k := range keys {
		args[i] = row[k]
		marks[i] = "?"
	}
	_, err := db.ExecContext(context.Background(), "INSERT INTO "+table+" ("+strings.Join(keys, ",")+") VALUES ("+strings.Join(marks, ",")+")", args...)
	return err
}

func instanceFixture() map[string]any {
	return map[string]any{
		"instance_id": "instance-1", "node_role": "local", "environment": "test",
		"owner_public_key_version": 1, "state": "INITIALIZED", "state_version": 1,
		"created_at": schemaTime, "updated_at": schemaTime,
	}
}

func walletFixture() map[string]any {
	return map[string]any{
		"instance_id": "instance-1", "wallet_id": "wallet-1", "mode": "local_hd", "state": "CREATE_PENDING",
		"state_version": 1, "created_at": schemaTime, "updated_at": schemaTime,
	}
}

func operationFixture() map[string]any {
	return map[string]any{
		"instance_id": "instance-1", "operation_id": "operation-1", "kind": "WALLET_CREATE", "state": "PENDING",
		"state_version": 1, "created_at": schemaTime, "updated_at": schemaTime,
	}
}

func idempotencyFixture() map[string]any {
	sum := sha256.Sum256([]byte("non-secret-request"))
	return map[string]any{
		"instance_id": "instance-1", "caller_id": "owner-1", "kind": "WALLET_CREATE", "idempotency_key": "request-1",
		"operation_id": "operation-1", "body_hash": sum[:], "created_at": schemaTime,
	}
}

func requireConstraint(t *testing.T, err error) {
	t.Helper()
	var se *modernsqlite.Error
	if !errors.As(err, &se) || se.Code()&0xff != 19 {
		t.Fatalf("expected SQLite constraint rejection, got %v", err)
	}
}

func seedInstance(t *testing.T, s *Store) {
	t.Helper()
	if err := insertFixture(s.db, "instance_metadata", instanceFixture()); err != nil {
		t.Fatal(err)
	}
}

func TestBusinessBaselineAndReopen(t *testing.T) {
	opts := storeOptions(t)
	old := openStore(t, opts)
	var before string
	if err := old.db.QueryRow("SELECT applied_at FROM schema_migrations WHERE version=1").Scan(&before); err != nil {
		t.Fatal(err)
	}
	checkError(t, old.Close(context.Background()), nil)
	s := openStore(t, opts)
	for _, name := range []string{"instance_metadata", "wallet_metadata", "operation_records", "idempotency_records"} {
		var strict, count int
		if err := s.db.QueryRow("SELECT strict FROM pragma_table_list WHERE schema='main' AND name=?", name).Scan(&strict); err != nil || strict != 1 {
			t.Fatalf("table not STRICT: %s %v", name, err)
		}
		if err := s.db.QueryRow("SELECT count(*) FROM " + name).Scan(&count); err != nil || count != 0 {
			t.Fatal("migration seeded business data")
		}
	}
	var head, count int
	var after string
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&head); err != nil || head != expectedSchemaVersion {
		t.Fatalf("schema version: %d %v", head, err)
	}
	if err := s.db.QueryRow("SELECT applied_at FROM schema_migrations WHERE version=1").Scan(&after); err != nil || after != before {
		t.Fatal("reopen rewrote the baseline")
	}
	rows, err := s.db.Query("SELECT name,checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		var actual []byte
		if err := rows.Scan(&name, &actual); err != nil {
			t.Fatal(err)
		}
		data, err := fs.ReadFile(bundled.Files(), name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if string(actual) != string(sum[:]) {
			t.Fatal("wrong migration checksum")
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	if count != expectedSchemaVersion {
		t.Fatal("missing migration history")
	}
	seedInstance(t, s)
	if err := insertFixture(s.db, "wallet_metadata", walletFixture()); err != nil {
		t.Fatal(err)
	}
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.Migrate(context.Background()), nil)
	if err := s.db.QueryRow("SELECT count(*) FROM wallet_metadata").Scan(&count); err != nil || count != 1 {
		t.Fatal("reopen changed business data")
	}
	rows, err = s.db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("foreign key violation after reopen")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceSingletonAndFieldConstraints(t *testing.T) {
	s := openStore(t, storeOptions(t))
	for _, edit := range []func(map[string]any){
		func(r map[string]any) { r["instance_id"] = nil }, func(r map[string]any) { r["instance_id"] = "" },
		func(r map[string]any) { r["instance_id"] = "ok\x00hidden" }, func(r map[string]any) { r["instance_id"] = "../escape" },
		func(r map[string]any) { r["instance_id"] = "钱包" }, func(r map[string]any) { r["instance_id"] = strings.Repeat("a", 129) },
		func(r map[string]any) { r["node_role"] = "admin" }, func(r map[string]any) { r["environment"] = " " },
		func(r map[string]any) { r["owner_public_key_version"] = 0 }, func(r map[string]any) { r["owner_public_key_version"] = -1 },
		func(r map[string]any) { r["state"] = "READY" }, func(r map[string]any) { r["state_version"] = 0 },
		func(r map[string]any) { r["state_version"] = 1.5 }, func(r map[string]any) { r["state_version"] = float64(domaincore.MaxVersion) + 1 },
		func(r map[string]any) { r["singleton"] = 2 }, func(r map[string]any) { r["singleton"] = nil },
	} {
		row := instanceFixture()
		edit(row)
		requireConstraint(t, insertFixture(s.db, "instance_metadata", row))
	}
	row := instanceFixture()
	row["state"] = "UNINITIALIZED"
	row["owner_public_key_version"] = 0
	row["state_version"] = int64(domaincore.MaxVersion)
	if err := insertFixture(s.db, "instance_metadata", row); err != nil {
		t.Fatal(err)
	}
	second := instanceFixture()
	second["instance_id"] = "instance-2"
	requireConstraint(t, insertFixture(s.db, "instance_metadata", second))
}

func TestBusinessTimestampRepresentation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	nulTime := instanceFixture()
	nulTime["created_at"] = schemaTime + "\x00hidden"
	nulTime["updated_at"] = schemaTime + "\x00hidden"
	requireConstraint(t, insertFixture(s.db, "instance_metadata", nulTime))
	for _, bad := range []string{"2026-09-15T00:00:00Z", "2026-09-15T00:00:00.000000000+00:00", "2026-02-29T00:00:00.000000000Z", "2026-09-31T00:00:00.000000000Z", "2026-09-15T24:00:00.000000000Z", "2026-09-15T00:00:60.000000000Z", "0000-01-01T00:00:00.000000000Z", "0001-01-01T00:00:00.000000000Z", "2026-09-15T00:00:00.00000000XZ"} {
		r := instanceFixture()
		r["created_at"], r["updated_at"] = bad, bad
		requireConstraint(t, insertFixture(s.db, "instance_metadata", r))
	}
	r := instanceFixture()
	r["updated_at"] = "2026-09-14T23:59:59.999999999Z"
	requireConstraint(t, insertFixture(s.db, "instance_metadata", r))
	time0 := time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC)
	r = instanceFixture()
	r["created_at"] = time0.Format(businessTimeLayout)
	r["updated_at"] = time0.Add(time.Nanosecond).Format(businessTimeLayout)
	if err := insertFixture(s.db, "instance_metadata", r); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRow("SELECT updated_at FROM instance_metadata").Scan(&stored); err != nil || stored != "2026-09-15T00:00:00.000000001Z" {
		t.Fatal("nanosecond precision lost")
	}
}

func TestWalletOwnershipAndEnums(t *testing.T) {
	s := openStore(t, storeOptions(t))
	requireConstraint(t, insertFixture(s.db, "wallet_metadata", walletFixture()))
	seedInstance(t, s)
	for _, edit := range []func(map[string]any){
		func(r map[string]any) { r["instance_id"] = "other-instance" }, func(r map[string]any) { r["wallet_id"] = nil },
		func(r map[string]any) { r["mode"] = "unknown" }, func(r map[string]any) { r["state"] = "unknown" },
		func(r map[string]any) { r["state"] = "REFRESH_COMMITTING" }, func(r map[string]any) { r["state_version"] = -1 },
	} {
		r := walletFixture()
		edit(r)
		requireConstraint(t, insertFixture(s.db, "wallet_metadata", r))
	}
	if err := insertFixture(s.db, "wallet_metadata", walletFixture()); err != nil {
		t.Fatal(err)
	}
	requireConstraint(t, insertFixture(s.db, "wallet_metadata", walletFixture()))
	r := walletFixture()
	r["wallet_id"] = "Wallet-1"
	r["mode"] = "mpc_2of2"
	r["state"] = "REFRESH_COMMITTING"
	if err := insertFixture(s.db, "wallet_metadata", r); err != nil {
		t.Fatal(err)
	} // IDs remain case-sensitive.
	_, err := s.db.Exec("DELETE FROM instance_metadata")
	requireConstraint(t, err)
}

func TestOperationOutcomeConstraints(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedInstance(t, s)
	for _, edit := range []func(map[string]any){
		func(r map[string]any) { r["wallet_id"] = nil }, func(r map[string]any) { r["wallet_id"] = "wallet-1" },
		func(r map[string]any) { r["kind"] = "SIGN" }, func(r map[string]any) { r["state"] = "unknown" },
		func(r map[string]any) { r["result"] = []byte("premature") }, func(r map[string]any) { r["error_code"] = "STORAGE_FAILURE" },
		func(r map[string]any) { r["state"] = "SUCCEEDED" }, func(r map[string]any) { r["state"] = "FAILED" },
		func(r map[string]any) { r["state"] = "FAILED"; r["error_code"] = "COMMIT_UNKNOWN" },
		func(r map[string]any) { r["state"] = "FAILED"; r["error_code"] = "SECRET-CANARY" },
		func(r map[string]any) { r["state"] = "SUCCEEDED"; r["result"] = make([]byte, 65537) },
		func(r map[string]any) { r["result"] = nil },
	} {
		r := operationFixture()
		edit(r)
		requireConstraint(t, insertFixture(s.db, "operation_records", r))
	}
	for i, state := range []string{"PENDING", "RUNNING", "SUCCEEDED", "FAILED", "RECOVERY_REQUIRED"} {
		r := operationFixture()
		r["operation_id"] = state
		r["state"] = state
		if i == 2 {
			r["result"] = make([]byte, 65536)
		}
		if i == 3 {
			r["error_code"] = "STORAGE_FAILURE"
		}
		if i == 4 {
			r["error_code"] = "COMMIT_UNKNOWN"
		}
		if err := insertFixture(s.db, "operation_records", r); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIdempotencyIdentityAndAssociation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedInstance(t, s)
	if err := insertFixture(s.db, "operation_records", operationFixture()); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(map[string]any){
		func(r map[string]any) { r["wallet_id"] = nil }, func(r map[string]any) { r["wallet_id"] = "wallet-1" },
		func(r map[string]any) { r["body_hash"] = make([]byte, 32) }, func(r map[string]any) { r["body_hash"] = []byte("short") },
		func(r map[string]any) { r["body_hash"] = strings.Repeat("x", 32) }, func(r map[string]any) { r["operation_id"] = "missing" },
		func(r map[string]any) { r["instance_id"] = "other" }, func(r map[string]any) { r["kind"] = "INSTANCE_INIT" },
		func(r map[string]any) { r["caller_id"] = "" }, func(r map[string]any) { r["idempotency_key"] = strings.Repeat("k", 257) },
	} {
		r := idempotencyFixture()
		edit(r)
		requireConstraint(t, insertFixture(s.db, "idempotency_records", r))
	}
	first := idempotencyFixture()
	if err := insertFixture(s.db, "idempotency_records", first); err != nil {
		t.Fatal(err)
	}
	retry := maps.Clone(first)
	retry["body_hash"] = shaBytes("different-body")
	requireConstraint(t, insertFixture(s.db, "idempotency_records", retry))
	other := maps.Clone(first)
	other["caller_id"] = "owner-2"
	if err := insertFixture(s.db, "idempotency_records", other); err != nil {
		t.Fatal(err)
	}
	_, err := s.db.Exec("DELETE FROM operation_records")
	requireConstraint(t, err)
}

func shaBytes(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func TestDeferredOperationReferenceAtCommit(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedInstance(t, s)
	for _, complete := range []bool{false, true} {
		conn, err := s.db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		tx, err := conn.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := insertFixture(tx, "idempotency_records", idempotencyFixture()); err != nil {
			t.Fatal("reference was checked before commit", err)
		}
		if complete {
			if err := insertFixture(tx, "operation_records", operationFixture()); err != nil {
				t.Fatal(err)
			}
		}
		err = tx.Commit()
		if complete {
			checkError(t, err, nil)
		} else {
			requireConstraint(t, err)
		}
		_ = tx.Rollback()
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
		var count int
		if err := s.db.QueryRow("SELECT count(*) FROM idempotency_records").Scan(&count); err != nil {
			t.Fatal(err)
		}
		want := 0
		if complete {
			want = 1
		}
		if count != want {
			t.Fatalf("inconsistent commit: %d", count)
		}
	}
}

func TestConcurrentIdempotencyUniqueKey(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 2
	s := openStore(t, opts)
	seedInstance(t, s)
	if err := insertFixture(s.db, "operation_records", operationFixture()); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- insertFixture(s.db, "idempotency_records", idempotencyFixture())
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			requireConstraint(t, err)
		}
	}
	if success != 1 {
		t.Fatalf("unique key allowed %d inserts", success)
	}
}

func TestScopeIndexesSupportQueries(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedInstance(t, s)
	for _, q := range []string{
		"SELECT * FROM wallet_metadata WHERE instance_id='instance-1' AND wallet_id>'a' ORDER BY wallet_id LIMIT 10",
		"SELECT * FROM operation_records WHERE instance_id='instance-1' AND wallet_id='' AND operation_id>'a' ORDER BY operation_id LIMIT 10",
		"SELECT * FROM idempotency_records WHERE instance_id='instance-1' AND wallet_id='' AND caller_id='owner-1' AND kind='WALLET_CREATE' AND idempotency_key='request-1'",
	} {
		rows, err := s.db.Query("EXPLAIN QUERY PLAN " + q)
		if err != nil {
			t.Fatal(err)
		}
		indexed := false
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(detail, "SEARCH") && strings.Contains(detail, "INDEX") {
				indexed = true
			}
			if strings.Contains(detail, "TEMP B-TREE") {
				t.Fatal("scope cursor requires sorting")
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		if !indexed {
			t.Fatal("scope lookup scanned table")
		}
	}
}
