//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"strings"
	"testing"
)

func TestDatabaseHealthChecks(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	for _, check := range []func(context.Context) error{s.Health, s.QuickCheck, s.IntegrityCheck} {
		checkError(t, check(context.Background()), nil)
		checkError(t, check(nil), domaincore.ErrInvalidArgument)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		checkError(t, check(ctx), context.Canceled)
		checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			checkError(t, check(p.Context()), domaincore.ErrNestedTransaction)
			return nil
		}), domaincore.ErrNestedTransaction)
	}
	if _, err := s.db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	checkError(t, s.Health(context.Background()), domaincore.ErrStorageFailure)
	checkError(t, s.Close(context.Background()), nil)
	for _, check := range []func(context.Context) error{s.Health, s.QuickCheck, s.IntegrityCheck} {
		checkError(t, check(context.Background()), domaincore.ErrStorageClosed)
	}
}

func TestQuickCheckDetectsBadRowsAndIntegrityChecksForeignKeys(t *testing.T) {
	for _, badFK := range []bool{false, true} {
		s := openStore(t, storeOptions(t))
		initializeRepo(t, s, domaincore.RoleLocal)
		checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			_, err := createIdempotentOperation(p, repoIdempotency())
			return err
		}), nil)
		c, err := s.db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		queries := []string{"PRAGMA ignore_check_constraints=ON", "UPDATE operation_records SET state='BROKEN'", "PRAGMA ignore_check_constraints=OFF"}
		if badFK {
			queries = []string{"PRAGMA foreign_keys=OFF", "DELETE FROM operation_records", "PRAGMA foreign_keys=ON"}
		}
		for _, q := range queries {
			if _, err := c.ExecContext(context.Background(), q); err != nil {
				t.Fatal(err)
			}
		}
		checkError(t, c.Close(), nil)
		checkError(t, s.Health(context.Background()), nil) // Lightweight availability is not integrity.
		want := error(domaincore.ErrStorageFailure)
		if badFK {
			want = nil
		} // quick_check does not check foreign keys.
		checkError(t, s.QuickCheck(context.Background()), want)
		checkError(t, s.IntegrityCheck(context.Background()), domaincore.ErrStorageFailure)
	}
}

type healthFaultDriver struct {
	driver.Driver
	mode string
}

func (d healthFaultDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	return healthFaultConn{c.(physicalConnection), d.mode}, nil
}

type healthFaultConn struct {
	physicalConnection
	mode string
}

func (c healthFaultConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if q == "PRAGMA main.quick_check(1)" {
		if c.mode == "query-error" {
			return nil, errors.New("SECRET-CANARY-query")
		}
		return &healthFaultRows{mode: c.mode}, nil
	}
	return c.physicalConnection.QueryContext(ctx, q, args)
}

type healthFaultRows struct {
	mode string
	n    int
}

func (r *healthFaultRows) Columns() []string {
	if r.mode == "columns" {
		return []string{"one", "two"}
	}
	return []string{"quick_check"}
}

func (r *healthFaultRows) Close() error {
	if r.mode == "close-error" {
		return errors.New("SECRET-CANARY-close")
	}
	return nil
}

func (r *healthFaultRows) Next(v []driver.Value) error {
	if r.mode == "iteration-error" {
		return errors.New("SECRET-CANARY-iteration")
	}
	if r.mode == "empty" || r.n >= 1 && r.mode != "extra" || r.n >= 2 {
		return io.EOF
	}
	r.n++
	v[0] = "ok"
	if r.mode == "diagnostic" {
		v[0] = "SECRET-CANARY-corrupt-row"
	}
	if r.mode == "wrong-type" {
		v[0] = []byte("ok")
	}
	return nil
}

func TestHealthRejectsMalformedResultsWithoutDiagnostics(t *testing.T) {
	for _, mode := range []string{"query-error", "columns", "close-error", "iteration-error", "empty", "extra", "diagnostic", "wrong-type"} {
		t.Run(mode, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			s.connector.native = healthFaultDriver{s.connector.native, mode}
			err := s.QuickCheck(context.Background())
			if !errors.Is(err, domaincore.ErrStorageFailure) && !errors.Is(err, domaincore.ErrStorageConfiguration) {
				t.Fatalf("unexpected error: %v", err)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatal("raw diagnostics leaked")
			}
		})
	}
}
