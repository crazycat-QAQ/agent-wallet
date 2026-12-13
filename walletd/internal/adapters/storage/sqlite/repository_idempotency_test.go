//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"testing"
	"time"
)

func repoIdempotency() storagemodel.IdempotencyRecord {
	return storagemodel.IdempotencyRecord{
		Ref:      storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, CallerID: "owner-1", Kind: domaincore.OperationWalletCreate, Key: "request-1"},
		BodyHash: [32]byte{1}, OperationID: "operation-1", CreatedAt: repoVersion().CreatedAt,
	}
}

// Follow the returned association, including on retries that propose a new ID.
func createIdempotentOperation(p storageports.TxPorts, candidate storagemodel.IdempotencyRecord) (storagemodel.IdempotencyRecord, error) {
	r, err := p.Idempotency().CreateOrGet(p.Context(), candidate)
	if err != nil {
		return r, err
	}
	ref := domaincore.OperationRef{Scope: r.Ref.Scope, OperationID: r.OperationID}
	_, err = p.Operations().Get(p.Context(), ref)
	if errors.Is(err, domaincore.ErrNotFound) {
		op := repoOperation(string(r.OperationID))
		op.Ref, op.Kind = ref, r.Ref.Kind
		err = p.Operations().Create(p.Context(), op)
	}
	return r, err
}

func TestIdempotencyReplayPreservesOriginalAndResult(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	initializeRepo(t, s, domaincore.RoleLocal)
	original := repoIdempotency()
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		got, err := p.Idempotency().CreateOrGet(p.Context(), original)
		checkError(t, err, nil)
		if got != original {
			t.Fatal("first insert changed candidate")
		}
		retry := original
		retry.OperationID = "unused-operation"
		retry.CreatedAt = retry.CreatedAt.Add(time.Hour)
		got, err = createIdempotentOperation(p, retry) // Before the deferred Operation exists.
		if got != original {
			t.Fatal("same-transaction replay replaced original")
		}
		return err
	}), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	for _, state := range []domaincore.OperationState{domaincore.OperationPending, domaincore.OperationRunning, domaincore.OperationSucceeded} {
		checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			ctx := p.Context()
			op, err := p.Operations().Get(ctx, domaincore.OperationRef{Scope: original.Ref.Scope, OperationID: original.OperationID})
			if err != nil {
				return err
			}
			if state != domaincore.OperationPending {
				op.RecordVersion = bump(op.RecordVersion)
				op.State = state
				if state == domaincore.OperationSucceeded {
					op.Result = []byte(`{"walletId":"wallet-1"}`)
				}
				if err := p.Operations().CompareAndSet(ctx, op.Version-1, op); err != nil {
					return err
				}
			}
			retry := original
			retry.OperationID = "unused-operation"
			retry.CreatedAt = retry.CreatedAt.Add(time.Hour)
			got, err := createIdempotentOperation(p, retry)
			checkError(t, err, nil)
			if got != original {
				t.Fatal("replay changed identity, hash or timestamp")
			}
			again, err := p.Operations().Get(ctx, domaincore.OperationRef{Scope: got.Ref.Scope, OperationID: got.OperationID})
			checkError(t, err, nil)
			if again.State != state || string(again.Result) != string(op.Result) || again.Version != op.Version {
				t.Fatal("replay reset original operation")
			}
			retry.BodyHash[0]++
			got, err = p.Idempotency().CreateOrGet(ctx, retry)
			checkError(t, err, domaincore.ErrIdempotencyConflict)
			if got != (storagemodel.IdempotencyRecord{}) {
				t.Fatal("conflict exposed original record")
			}
			got, err = p.Idempotency().Get(ctx, original.Ref)
			checkError(t, err, nil)
			if got != original {
				t.Fatal("conflict overwrote original")
			}
			return nil // An explicitly handled business conflict permits commit.
		}), nil)
	}
	countBusiness(t, s, "idempotency_records", 1)
	countBusiness(t, s, "operation_records", 1)
}

func TestIdempotencyKeyScopeAndValidation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		base := repoIdempotency()
		for i, change := range []func(*storagemodel.IdempotencyRecord){
			func(*storagemodel.IdempotencyRecord) {},
			func(r *storagemodel.IdempotencyRecord) { r.Ref.CallerID = "owner-2"; r.OperationID = "operation-2" },
			func(r *storagemodel.IdempotencyRecord) {
				r.Ref.Kind = domaincore.OperationInstanceInit
				r.OperationID = "operation-3"
			},
			func(r *storagemodel.IdempotencyRecord) { r.Ref.Key = "request-2"; r.OperationID = "operation-4" },
		} {
			candidate := base
			change(&candidate)
			candidate.BodyHash[0] = byte(i + 1)
			got, err := createIdempotentOperation(p, candidate)
			checkError(t, err, nil)
			if got != candidate {
				t.Fatal("different scoped key reused another record")
			}
		}
		for _, change := range []func(*storagemodel.IdempotencyRecord){
			func(r *storagemodel.IdempotencyRecord) { r.BodyHash = [32]byte{} },
			func(r *storagemodel.IdempotencyRecord) { r.OperationID = "" },
			func(r *storagemodel.IdempotencyRecord) { r.CreatedAt = time.Time{} },
			func(r *storagemodel.IdempotencyRecord) { r.Ref.CallerID = "" },
			func(r *storagemodel.IdempotencyRecord) { r.Ref.Key = "bad/key" },
			func(r *storagemodel.IdempotencyRecord) { r.Ref.Scope.WalletID = "wallet-1" },
		} {
			candidate := base
			change(&candidate)
			got, err := p.Idempotency().CreateOrGet(p.Context(), candidate)
			checkError(t, err, domaincore.ErrInvalidArgument)
			if got != (storagemodel.IdempotencyRecord{}) {
				t.Fatal("invalid candidate returned a record")
			}
		}
		base.Ref.Scope.InstanceID = "other-instance"
		got, err := p.Idempotency().CreateOrGet(p.Context(), base)
		checkError(t, err, domaincore.ErrScopeMismatch)
		if got != (storagemodel.IdempotencyRecord{}) {
			t.Fatal("foreign scope returned a record")
		}
		return nil
	}), nil)
	countBusiness(t, s, "idempotency_records", 4)
}

func TestIdempotencyAtomicRollbackAndDeferredAssociation(t *testing.T) {
	for _, mode := range []string{"callback-error", "canceled-call", "missing-operation", "wrong-kind"} {
		t.Run(mode, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, domaincore.RoleLocal)
			abort := errors.New("abort")
			want := error(domaincore.ErrCommitUnknown)
			if mode == "callback-error" {
				want = abort
			}
			if mode == "canceled-call" {
				want = context.Canceled
			}
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				r, err := p.Idempotency().CreateOrGet(p.Context(), repoIdempotency())
				if err != nil {
					return err
				}
				if mode == "missing-operation" {
					return nil
				}
				op := repoOperation(string(r.OperationID))
				if mode == "wrong-kind" {
					op.Kind = domaincore.OperationInstanceInit
				}
				if err := p.Operations().Create(p.Context(), op); err != nil {
					return err
				}
				if mode == "callback-error" {
					return abort
				}
				if mode == "canceled-call" {
					ctx, cancel := context.WithCancel(p.Context())
					cancel()
					got, err := p.Idempotency().CreateOrGet(ctx, r)
					checkError(t, err, context.Canceled)
					if got != (storagemodel.IdempotencyRecord{}) {
						t.Fatal("canceled call returned record")
					}
				}
				return nil
			})
			checkError(t, err, want)
			countBusiness(t, s, "idempotency_records", 0)
			countBusiness(t, s, "operation_records", 0)
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				_, err := createIdempotentOperation(p, repoIdempotency())
				return err
			}), nil)
		})
	}
}

func TestIdempotencyCompetingRequestsReuseWinner(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	inserted, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	done := make(chan error, 1)
	go func() {
		done <- s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			_, err := createIdempotentOperation(p, repoIdempotency())
			close(inserted)
			if err != nil {
				return err
			}
			<-release
			return nil
		})
	}()
	select {
	case <-inserted:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not start")
	}
	checkError(t, s.WithinTransaction(context.Background(), func(storageports.TxPorts) error {
		t.Fatal("overlapping callback ran")
		return nil
	}), domaincore.ErrTransactionInUse)
	release <- struct{}{}
	checkError(t, <-done, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		retry := repoIdempotency()
		retry.OperationID = "losing-operation"
		got, err := createIdempotentOperation(p, retry)
		if got != repoIdempotency() {
			t.Fatal("retry did not reuse winner")
		}
		return err
	}), nil)
	countBusiness(t, s, "idempotency_records", 1)
	countBusiness(t, s, "operation_records", 1)
}

func TestIdempotencyReconcilesUnknownCommit(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-commit", true: "lost-ack"}[committed], func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, domaincore.RoleLocal)
			s.db.SetMaxIdleConns(0)
			native := s.connector.native
			if committed {
				s.connector.native = commitAckDriver{native}
			} else {
				s.connector.native = beforeCommitFailureDriver{native}
			}
			calls := 0
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				calls++
				_, err := createIdempotentOperation(p, repoIdempotency())
				return err
			}), domaincore.ErrCommitUnknown)
			s.connector.native = native
			if calls != 1 {
				t.Fatal("callback retried")
			}
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				got, err := p.Idempotency().Get(p.Context(), repoIdempotency().Ref)
				if committed {
					checkError(t, err, nil)
					if got != repoIdempotency() {
						t.Fatal("lost committed association")
					}
				} else {
					checkError(t, err, domaincore.ErrNotFound)
				}
				_, err = createIdempotentOperation(p, repoIdempotency())
				return err
			}), nil)
			countBusiness(t, s, "idempotency_records", 1)
			countBusiness(t, s, "operation_records", 1)
		})
	}
}

type idempotencyFaultDriver struct {
	driver.Driver
	mode string
}

func (d idempotencyFaultDriver) Open(dsn string) (driver.Conn, error) {
	c, err := d.Driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	return idempotencyFaultConnection{c.(physicalConnection), d.mode}, nil
}

type idempotencyFaultConnection struct {
	physicalConnection
	mode string
}

func (c idempotencyFaultConnection) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if c.mode == "query" && strings.Contains(q, "FROM main.idempotency_records WHERE") {
		return nil, errors.New("SECRET-CANARY-query")
	}
	return c.physicalConnection.QueryContext(ctx, q, args)
}

func (c idempotencyFaultConnection) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if !strings.HasPrefix(q, "INSERT INTO main.idempotency_records") {
		return c.physicalConnection.ExecContext(ctx, q, args)
	}
	if c.mode == "insert" {
		return nil, errors.New("SECRET-CANARY-insert")
	}
	r, err := c.physicalConnection.ExecContext(ctx, q, args)
	if err != nil {
		return nil, err
	}
	return repositoryFaultResult{Result: r, mode: c.mode}, nil
}

func TestIdempotencyStorageFaultsAbortEvenIfIgnored(t *testing.T) {
	for _, mode := range []string{"query", "insert", "zero", "multiple", "count-error"} {
		t.Run(mode, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, domaincore.RoleLocal)
			s.db.SetMaxIdleConns(0)
			native := s.connector.native
			s.connector.native = idempotencyFaultDriver{native, mode}
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				if err := p.Operations().Create(p.Context(), repoOperation("operation-1")); err != nil {
					return err
				}
				got, err := p.Idempotency().CreateOrGet(p.Context(), repoIdempotency())
				checkError(t, err, domaincore.ErrStorageFailure)
				if got != (storagemodel.IdempotencyRecord{}) || strings.Contains(err.Error(), "CANARY") {
					t.Fatal("failed call leaked data")
				}
				return nil
			}), domaincore.ErrStorageFailure)
			s.connector.native = native
			countBusiness(t, s, "idempotency_records", 0)
			countBusiness(t, s, "operation_records", 0)
		})
	}
}
