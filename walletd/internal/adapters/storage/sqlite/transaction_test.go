//go:build linux || darwin

package sqlite

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Inject fixture SQL through the package-private guarded executor for targeted
// transaction tests. Production has no API/flag exposing arbitrary fixture SQL.
type transactionFixtureExecutor struct {
	ctx context.Context
	tx  *sql.Tx
}

func (e transactionFixtureExecutor) ExecContext(_ context.Context, q string, args ...any) (sql.Result, error) {
	return e.tx.ExecContext(e.ctx, q, args...)
}

func writeTransactionFixture(p storageports.TxPorts, table string, row map[string]any) error {
	bound := p.(*transactionPorts)
	var scope *transactionScope
	switch table {
	case "instance_metadata":
		scope = bound.instances.scope
	case "wallet_metadata":
		scope = bound.wallets.scope
	case "operation_records":
		scope = bound.operations.scope
	case "idempotency_records":
		scope = bound.idempotency.scope
	}
	return scope.use(p.Context(), func(ctx context.Context, tx *sql.Tx) error {
		return insertFixture(transactionFixtureExecutor{ctx, tx}, table, row)
	})
}

func countBusiness(t *testing.T, s *Store, table string, want int) {
	t.Helper()
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != want {
		t.Fatalf("%s count=%d want=%d err=%v", table, count, want, err)
	}
}

func TestUnitOfWorkCommitsFourRepositoriesTogether(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 2
	s := openStore(t, opts)
	observer, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	type traceKey struct{}
	root := context.WithValue(context.Background(), traceKey{}, "trace")
	var saved storageports.TxPorts
	err = s.WithinTransaction(root, func(p storageports.TxPorts) error {
		saved = p
		bound := p.(*transactionPorts)
		if p.Context().Value(traceKey{}) != "trace" {
			t.Fatal("context values lost")
		}
		for _, scope := range []*transactionScope{bound.instances.scope, bound.wallets.scope, bound.operations.scope, bound.idempotency.scope} {
			if scope != bound.scope {
				t.Fatal("repository detached from transaction")
			}
		}
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		if err := writeTransactionFixture(p, "wallet_metadata", walletFixture()); err != nil {
			return err
		}
		if err := writeTransactionFixture(p, "idempotency_records", idempotencyFixture()); err != nil {
			return err
		}
		if err := writeTransactionFixture(p, "operation_records", operationFixture()); err != nil {
			return err
		}
		var own, outside int
		if err := bound.scope.use(p.Context(), func(ctx context.Context, tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "SELECT count(*) FROM wallet_metadata").Scan(&own)
		}); err != nil {
			return err
		}
		if err := observer.QueryRowContext(root, "SELECT count(*) FROM wallet_metadata").Scan(&outside); err != nil {
			return err
		}
		if own != 1 || outside != 0 {
			t.Fatal("transaction visibility violated")
		}
		return nil
	})
	checkError(t, err, nil)
	if saved.Context().Err() != context.Canceled {
		t.Fatal("callback context outlived callback")
	}
	_ = observer.Close()
	for _, table := range []string{"instance_metadata", "wallet_metadata", "operation_records", "idempotency_records"} {
		countBusiness(t, s, table, 1)
	}
	_, err = saved.Wallets().Get(root, domaincore.WalletRef{})
	checkError(t, err, domaincore.ErrTransactionClosed)
}

func TestPeerReadEvidenceEndsBeforeMutationAndAtTransactionBoundary(t *testing.T) {
	db := openStore(t, storeOptions(t))
	var last *verifiedPeerReads
	read := func(p storageports.TxPorts, same bool) error {
		return p.(*transactionPorts).scope.read(p.Context(), func(c context.Context, _ *sql.Tx) error {
			current, _ := c.Value(peerReadsKey{}).(*verifiedPeerReads)
			if current == nil || (current == last) != same {
				t.Fatal("unexpected peer read snapshot")
			}
			last = current
			return nil
		})
	}
	err := db.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := read(p, false); err != nil {
			return err
		}
		if err := read(p, true); err != nil {
			return err
		}
		if err := p.(*transactionPorts).scope.use(p.Context(), func(c context.Context, tx *sql.Tx) error {
			if prior, _ := c.Value(peerReadsKey{}).(*verifiedPeerReads); prior != nil {
				t.Fatal("writer inherited verified peer reads")
			}
			return insertFixture(transactionFixtureExecutor{c, tx}, "instance_metadata", instanceFixture())
		}); err != nil {
			return err
		}
		return read(p, false)
	})
	checkError(t, err, nil)
	err = db.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return read(p, false) })
	checkError(t, err, nil)
}

func TestUnitOfWorkRollbackAndHandledNotFound(t *testing.T) {
	s := openStore(t, storeOptions(t))
	abort := errors.New("business rejected")
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		if err := writeTransactionFixture(p, "wallet_metadata", walletFixture()); err != nil {
			return err
		}
		return abort
	})
	checkError(t, err, abort)
	countBusiness(t, s, "instance_metadata", 0)
	countBusiness(t, s, "wallet_metadata", 0)
	err = s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		g := p.(*transactionPorts).scope
		err := g.use(p.Context(), func(ctx context.Context, tx *sql.Tx) error {
			var id string
			err := tx.QueryRowContext(ctx, "SELECT instance_id FROM instance_metadata").Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return domaincore.ErrNotFound
			}
			return err
		})
		if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		return writeTransactionFixture(p, "instance_metadata", instanceFixture())
	})
	checkError(t, err, nil)
	countBusiness(t, s, "instance_metadata", 1)
}

func TestIgnoredStorageFailureCannotCommit(t *testing.T) {
	s := openStore(t, storeOptions(t))
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		// Raw fixture SQL failure, before repository-specific semantic mapping.
		err := writeTransactionFixture(p, "instance_metadata", instanceFixture())
		checkError(t, err, domaincore.ErrStorageFailure)
		return nil
	})
	checkError(t, err, domaincore.ErrStorageFailure)
	countBusiness(t, s, "instance_metadata", 0)
}

func TestUnitOfWorkPanicInvalidatesAndRollsBack(t *testing.T) {
	s := openStore(t, storeOptions(t))
	marker := &struct{ label string }{"panic"}
	var saved storageports.TxPorts
	func() {
		defer func() {
			if recover() != marker {
				t.Fatal("panic was swallowed or replaced")
			}
		}()
		_ = s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			saved = p
			if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
				t.Fatal(err)
			}
			panic(marker)
		})
	}()
	countBusiness(t, s, "instance_metadata", 0)
	_, err := saved.Instances().Get(context.Background(), "instance-1")
	checkError(t, err, domaincore.ErrTransactionClosed)
	checkError(t, s.WithinTransaction(context.Background(), func(storageports.TxPorts) error { return nil }), nil)
}

func TestRecoveredRepositoryPanicStillAborts(t *testing.T) {
	s := openStore(t, storeOptions(t))
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		func() {
			defer func() { _ = recover() }()
			_ = p.(*transactionPorts).scope.use(p.Context(), func(context.Context, *sql.Tx) error { panic("repository panic") })
		}()
		return nil
	})
	checkError(t, err, domaincore.ErrStorageFailure)
	countBusiness(t, s, "instance_metadata", 0)
}

func TestUnscopedReentryFailsFast(t *testing.T) {
	s := openStore(t, storeOptions(t))
	called := false
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		return s.WithinTransaction(context.Background(), func(storageports.TxPorts) error { called = true; return nil })
	})
	checkError(t, err, domaincore.ErrTransactionInUse)
	if called {
		t.Fatal("unscoped nested callback ran")
	}
	countBusiness(t, s, "instance_metadata", 0)
}

func TestRepositoryRejectsAnotherTransactionContext(t *testing.T) {
	one := openStore(t, storeOptions(t))
	two := openStore(t, storeOptions(t))
	ready := make(chan storageports.TxPorts, 1)
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- one.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { ready <- p; <-release; return nil })
	}()
	var first storageports.TxPorts
	select {
	case first = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("first transaction did not start")
	}
	err := two.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, err := first.Instances().Get(p.Context(), "instance-1")
		return err
	})
	checkError(t, err, domaincore.ErrScopeMismatch)
	close(release)
	checkError(t, <-done, domaincore.ErrScopeMismatch)
}

func TestCleanupFailureAfterCommitReportsUnknown(t *testing.T) {
	opts := storeOptions(t)
	s, err := Open(context.Background(), opts)
	checkError(t, err, nil)
	s.db.SetMaxIdleConns(0)
	original := s.connector.native
	s.connector.native = failingCloseDriver{original}
	t.Cleanup(func() { _ = s.Close(context.Background()); _ = s.directory.Close() }) // The test fake really closes the native handle.
	err = s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		return writeTransactionFixture(p, "instance_metadata", instanceFixture())
	})
	checkError(t, err, domaincore.ErrCommitUnknown)
	checkError(t, s.Verify(context.Background()), domaincore.ErrStorageFailure)
	checkError(t, s.Migrate(context.Background()), domaincore.ErrStorageFailure)
	called := false
	checkError(t, s.WithinTransaction(context.Background(), func(storageports.TxPorts) error { called = true; return nil }), domaincore.ErrStorageFailure)
	if called {
		t.Fatal("failed store accepted another writer")
	}
	s.connector.native = original
	countBusiness(t, s, "instance_metadata", 1)
}

type rollbackFailureDriver struct{ driver.Driver }

func (d rollbackFailureDriver) Open(dsn string) (driver.Conn, error) {
	c, e := d.Driver.Open(dsn)
	if e != nil {
		return nil, e
	}
	return rollbackFailureConn{c.(physicalConnection)}, nil
}

type rollbackFailureConn struct{ physicalConnection }

func (c rollbackFailureConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	tx, e := c.physicalConnection.BeginTx(ctx, o)
	if e != nil {
		return nil, e
	}
	return rollbackFailureTx{tx}, nil
}

type rollbackFailureTx struct{ driver.Tx }

func (t rollbackFailureTx) Rollback() error { return errors.New("SECRET-CANARY-rollback-failure") }

func TestRollbackFailureDiscardsConnection(t *testing.T) {
	s := openStore(t, storeOptions(t))
	s.db.SetMaxIdleConns(0)
	s.connector.native = rollbackFailureDriver{s.connector.native}
	abort := errors.New("business rejected")
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		return abort
	})
	checkError(t, err, abort)
	countBusiness(t, s, "instance_metadata", 0)
}

func TestTransactionCancellation(t *testing.T) {
	for _, whole := range []bool{true, false} {
		s := openStore(t, storeOptions(t))
		root, cancel := context.WithCancel(context.Background())
		err := s.WithinTransaction(root, func(p storageports.TxPorts) error {
			if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
				return err
			}
			if whole {
				cancel()
				return nil
			}
			call, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer stop()
			err := p.(*transactionPorts).scope.use(call, func(ctx context.Context, _ *sql.Tx) error { <-ctx.Done(); return nil })
			checkError(t, err, context.DeadlineExceeded)
			return nil // A swallowed operation timeout still aborts the transaction.
		})
		want := error(context.DeadlineExceeded)
		if whole {
			want = context.Canceled
		}
		checkError(t, err, want)
		cancel()
		countBusiness(t, s, "instance_metadata", 0)
	}
}

func TestScopedNestedTransactionsAndLifecycleAreRejected(t *testing.T) {
	for _, which := range []string{"same", "other", "verify", "migrate", "close"} {
		t.Run(which, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			other := openStore(t, storeOptions(t))
			nestedCalled := false
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
					return err
				}
				fn := func(storageports.TxPorts) error { nestedCalled = true; return nil }
				var err error
				switch which {
				case "same":
					err = s.WithinTransaction(p.Context(), fn)
				case "other":
					err = other.WithinTransaction(context.WithoutCancel(p.Context()), fn)
				case "verify":
					err = s.Verify(p.Context())
				case "migrate":
					err = s.Migrate(p.Context())
				case "close":
					err = s.Close(p.Context())
				}
				checkError(t, err, domaincore.ErrNestedTransaction)
				return nil
			})
			checkError(t, err, domaincore.ErrNestedTransaction)
			if nestedCalled {
				t.Fatal("nested callback ran")
			}
			countBusiness(t, s, "instance_metadata", 0)
		})
	}
}

func TestOverlappingCallsDoNotDeadlockOrAbortIndependentWriter(t *testing.T) {
	s := openStore(t, storeOptions(t))
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
				return err
			}
			close(started)
			<-release
			return nil
		})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not start")
	}
	called := false
	err := s.WithinTransaction(context.Background(), func(storageports.TxPorts) error { called = true; return nil })
	checkError(t, err, domaincore.ErrTransactionInUse)
	if called {
		t.Fatal("overlapping callback ran")
	}
	close(release)
	checkError(t, <-done, nil)
	countBusiness(t, s, "instance_metadata", 1)
}

func TestConcurrentUseAndEscapedOperationAbort(t *testing.T) {
	for _, escape := range []bool{false, true} {
		s := openStore(t, storeOptions(t))
		done := make(chan error, 1)
		err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			g := p.(*transactionPorts).scope
			started, release := make(chan struct{}), make(chan struct{})
			go func() {
				done <- g.use(p.Context(), func(ctx context.Context, tx *sql.Tx) error {
					if err := insertFixture(transactionFixtureExecutor{ctx, tx}, "instance_metadata", instanceFixture()); err != nil {
						return err
					}
					close(started)
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				})
			}()
			select {
			case <-started:
			case err := <-done:
				return err
			case <-time.After(5 * time.Second):
				close(release)
				return domaincore.ErrStorageFailure
			}
			if escape {
				return nil
			} // seal must cancel/wait for the outstanding operation.
			checkError(t, g.use(p.Context(), func(context.Context, *sql.Tx) error { return nil }), domaincore.ErrTransactionInUse)
			close(release)
			checkError(t, <-done, domaincore.ErrTransactionInUse)
			return nil
		})
		checkError(t, err, domaincore.ErrTransactionInUse)
		if escape {
			checkError(t, <-done, context.Canceled)
		}
		countBusiness(t, s, "instance_metadata", 0)
	}
}

func TestRepositoryBindingsCloseAfterCallback(t *testing.T) {
	s := openStore(t, storeOptions(t))
	var calls []func(context.Context) error
	var scopeCtx context.Context
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		scopeCtx = p.Context()
		calls = []func(context.Context) error{
			func(c context.Context) error { return p.Instances().Create(c, storagemodel.InstanceMetadata{}) },
			func(c context.Context) error { _, e := p.Instances().Get(c, "instance-1"); return e },
			func(c context.Context) error {
				return p.Instances().CompareAndSet(c, 1, storagemodel.InstanceMetadata{})
			},
			func(c context.Context) error { return p.Wallets().Create(c, storagemodel.WalletMetadata{}) },
			func(c context.Context) error { _, e := p.Wallets().Get(c, domaincore.WalletRef{}); return e },
			func(c context.Context) error { _, e := p.Wallets().List(c, storagemodel.WalletQuery{}); return e },
			func(c context.Context) error { return p.Wallets().CompareAndSet(c, 1, storagemodel.WalletMetadata{}) },
			func(c context.Context) error { return p.Operations().Create(c, storagemodel.OperationRecord{}) },
			func(c context.Context) error { _, e := p.Operations().Get(c, domaincore.OperationRef{}); return e },
			func(c context.Context) error { _, e := p.Operations().List(c, storagemodel.OperationQuery{}); return e },
			func(c context.Context) error {
				return p.Operations().CompareAndSet(c, 1, storagemodel.OperationRecord{})
			},
			func(c context.Context) error { _, e := p.Idempotency().Get(c, storagemodel.IdempotencyRef{}); return e },
			func(c context.Context) error {
				_, e := p.Idempotency().CreateOrGet(c, storagemodel.IdempotencyRecord{})
				return e
			},
		}
		checkError(t, calls[len(calls)-1](p.Context()), domaincore.ErrInvalidArgument)
		return nil
	})
	checkError(t, err, nil)
	for _, call := range calls {
		checkError(t, call(context.Background()), domaincore.ErrTransactionClosed)
	}
	checkError(t, s.WithinTransaction(scopeCtx, func(storageports.TxPorts) error { return nil }), domaincore.ErrTransactionClosed)
}

type beforeCommitFailureDriver struct{ driver.Driver }

func (d beforeCommitFailureDriver) Open(dsn string) (driver.Conn, error) {
	c, e := d.Driver.Open(dsn)
	if e != nil {
		return nil, e
	}
	return beforeCommitFailureConn{c.(physicalConnection)}, nil
}

type beforeCommitFailureConn struct{ physicalConnection }

func (c beforeCommitFailureConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	tx, e := c.physicalConnection.BeginTx(ctx, o)
	if e != nil {
		return nil, e
	}
	return beforeCommitFailureTx{tx}, nil
}

type beforeCommitFailureTx struct{ driver.Tx }

func (t beforeCommitFailureTx) Commit() error { return errors.New("SECRET-CANARY-commit-failure") }

func TestCommitOutcomeUnknownDoesNotRetry(t *testing.T) {
	for _, commits := range []bool{false, true} {
		s := openStore(t, storeOptions(t))
		s.db.SetMaxIdleConns(0)
		if commits {
			s.connector.native = commitAckDriver{s.connector.native}
		} else {
			s.connector.native = beforeCommitFailureDriver{s.connector.native}
		}
		called := 0
		err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			called++
			return writeTransactionFixture(p, "instance_metadata", instanceFixture())
		})
		checkError(t, err, domaincore.ErrCommitUnknown)
		if called != 1 {
			t.Fatal("callback retried")
		}
		want := 0
		if commits {
			want = 1
		}
		countBusiness(t, s, "instance_metadata", want)
	}
}

func TestDeferredConstraintFailureDoesNotLeaveOpenTransaction(t *testing.T) {
	s := openStore(t, storeOptions(t))
	err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
			return err
		}
		return writeTransactionFixture(p, "idempotency_records", idempotencyFixture()) // No matching Operation.
	})
	checkError(t, err, domaincore.ErrCommitUnknown)
	countBusiness(t, s, "instance_metadata", 0)
	countBusiness(t, s, "idempotency_records", 0)
	checkError(t, s.WithinTransaction(context.Background(), func(storageports.TxPorts) error { return nil }), nil)
}

func TestStoreClosePreventsLateTransactionCommit(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			if err := writeTransactionFixture(p, "instance_metadata", instanceFixture()); err != nil {
				return err
			}
			close(started)
			<-release
			return nil
		})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("transaction did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	checkError(t, s.Close(ctx), context.DeadlineExceeded)
	_, err := localfs.Acquire(context.Background(), opts.Directory)
	checkError(t, err, domaincore.ErrDataDirectoryInUse)
	close(release)
	checkError(t, <-done, domaincore.ErrStorageClosed)
	checkError(t, s.Close(context.Background()), nil)
	countBusiness(t, openStore(t, opts), "instance_metadata", 0)
}

func TestTransactionPreconditions(t *testing.T) {
	s := openStore(t, storeOptions(t))
	fn := func(storageports.TxPorts) error { t.Fatal("callback must not run"); return nil }
	checkError(t, s.WithinTransaction(context.Background(), nil), domaincore.ErrInvalidArgument)
	checkError(t, s.WithinTransaction(nil, fn), domaincore.ErrInvalidArgument)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checkError(t, s.WithinTransaction(ctx, fn), context.Canceled)
	var zero Store
	checkError(t, zero.WithinTransaction(context.Background(), fn), domaincore.ErrStorageClosed)
}

func TestTransactionProcessHelper(t *testing.T) {
	path := os.Getenv("WALLETD_TRANSACTION_HELPER_PATH")
	if path == "" {
		return
	}
	phase := os.Getenv("WALLETD_TRANSACTION_HELPER_PHASE")
	s, err := Open(context.Background(), Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
	if err != nil {
		fmt.Println(err)
		os.Exit(17)
	}
	err = s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if phase == "begin" {
			fmt.Println("READY")
			_, _ = os.Stdin.Read(make([]byte, 1))
		}
		if err := writeAcceptanceRecords(p); err != nil {
			return err
		}
		if phase == "before" {
			fmt.Println("READY")
			_, _ = os.Stdin.Read(make([]byte, 1))
		}
		return nil
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(18)
	}
	if phase == "after" {
		fmt.Println("READY")
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
	_ = s.Close(context.Background())
	os.Exit(0)
}

func TestBusinessTransactionKillRecovery(t *testing.T) {
	for _, phase := range []string{"begin", "before", "after"} {
		t.Run(phase, func(t *testing.T) {
			opts := storeOptions(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTransactionProcessHelper$")
			cmd.Env = append(os.Environ(), "WALLETD_TRANSACTION_HELPER_PATH="+opts.Directory.Path, "WALLETD_TRANSACTION_HELPER_PHASE="+phase)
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
				t.Fatalf("helper failed: %q %v", line, err)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			s := openStore(t, opts)
			want := 0
			if phase == "after" {
				want = 1
			}
			for _, table := range []string{"instance_metadata", "wallet_metadata", "operation_records", "idempotency_records"} {
				countBusiness(t, s, table, want)
			}
			checkError(t, s.IntegrityCheck(context.Background()), nil)
			if phase == "after" {
				checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
					retry := repoIdempotency()
					retry.OperationID = "retry-after-crash"
					got, err := createIdempotentOperation(p, retry)
					if err == nil && got.OperationID != "operation-1" {
						t.Fatal("crash retry lost original operation")
					}
					return err
				}), nil)
				countBusiness(t, s, "operation_records", 1)
			}
		})
	}
}
