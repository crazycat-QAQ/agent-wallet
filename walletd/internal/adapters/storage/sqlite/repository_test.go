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
	"sync"
	"testing"
	"time"
)

func repoVersion() domaincore.RecordVersion {
	t := time.Date(2026, 9, 17, 0, 0, 0, 123456789, time.UTC)
	return domaincore.RecordVersion{Version: 1, CreatedAt: t, UpdatedAt: t}
}

func repoInstance(role domaincore.NodeRole) storagemodel.InstanceMetadata {
	return storagemodel.InstanceMetadata{ID: "instance-1", NodeRole: role, Environment: "test", State: domaincore.InstanceUninitialized, RecordVersion: repoVersion()}
}

func repoWallet(id string) storagemodel.WalletMetadata {
	return storagemodel.WalletMetadata{Ref: domaincore.WalletRef{InstanceID: "instance-1", WalletID: domaincore.WalletID(id)}, Mode: domaincore.WalletLocalHD, State: domaincore.WalletCreatePending, RecordVersion: repoVersion()}
}

func repoOperation(id string) storagemodel.OperationRecord {
	return storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, OperationID: domaincore.OperationID(id)}, Kind: domaincore.OperationWalletCreate, State: domaincore.OperationPending, RecordVersion: repoVersion()}
}

func bump(v domaincore.RecordVersion) domaincore.RecordVersion {
	v.Version++
	v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
	return v
}

func initializeRepo(t *testing.T, s *Store, role domaincore.NodeRole) {
	t.Helper()
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		i := repoInstance(role)
		if err := p.Instances().Create(p.Context(), i); err != nil {
			return err
		}
		i.State = domaincore.InstanceInitialized
		i.OwnerPublicKeyVersion = 1
		i.RecordVersion = bump(i.RecordVersion)
		return p.Instances().CompareAndSet(p.Context(), 1, i)
	}), nil)
}

func TestRepositoriesPersistThroughPublicPorts(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		i := repoInstance(domaincore.RoleLocal)
		if _, err := p.Instances().Get(ctx, i.ID); !errors.Is(err, domaincore.ErrNotFound) {
			t.Fatalf("empty Get: %v", err)
		}
		if err := p.Instances().Create(ctx, i); err != nil {
			return err
		}
		checkError(t, p.Instances().Create(ctx, i), domaincore.ErrAlreadyExists)
		w := repoWallet("wallet-1")
		checkError(t, p.Wallets().Create(ctx, w), domaincore.ErrInvalidTransition)
		i.State = domaincore.InstanceInitialized
		i.OwnerPublicKeyVersion = 1
		i.RecordVersion = bump(i.RecordVersion)
		if err := p.Instances().CompareAndSet(ctx, 1, i); err != nil {
			return err
		}
		got, err := p.Instances().Get(ctx, i.ID)
		if err != nil {
			return err
		}
		if got != i {
			t.Fatal("instance roundtrip mismatch")
		}
		if err := p.Wallets().Create(ctx, w); err != nil {
			return err
		}
		checkError(t, p.Wallets().Create(ctx, w), domaincore.ErrAlreadyExists)
		w.RecordVersion = bump(w.RecordVersion)
		w.State = domaincore.WalletMaterialStaged
		if err := p.Wallets().CompareAndSet(ctx, 1, w); err != nil {
			return err
		}
		op := repoOperation("op-1")
		if err := p.Operations().Create(ctx, op); err != nil {
			return err
		}
		checkError(t, p.Operations().Create(ctx, op), domaincore.ErrAlreadyExists)
		op.RecordVersion = bump(op.RecordVersion)
		op.State = domaincore.OperationRunning
		if err := p.Operations().CompareAndSet(ctx, 1, op); err != nil {
			return err
		}
		op.RecordVersion = bump(op.RecordVersion)
		op.State = domaincore.OperationSucceeded
		op.Result = []byte(`{"walletId":"wallet-1"}`)
		if err := p.Operations().CompareAndSet(ctx, 2, op); err != nil {
			return err
		}
		op.Result[0] = 'X' // Mutating the input after return cannot modify stored bytes.
		return nil
	}), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		w, err := p.Wallets().Get(p.Context(), repoWallet("wallet-1").Ref)
		if err != nil {
			return err
		}
		if w.State != domaincore.WalletMaterialStaged || w.Version != 2 || !w.CreatedAt.Equal(repoVersion().CreatedAt) {
			t.Fatal("wallet roundtrip mismatch")
		}
		op, err := p.Operations().Get(p.Context(), repoOperation("op-1").Ref)
		if err != nil {
			return err
		}
		if string(op.Result) != `{"walletId":"wallet-1"}` || op.Version != 3 {
			t.Fatal("operation roundtrip mismatch")
		}
		op.Result[0] = 'Y'
		again, err := p.Operations().Get(p.Context(), op.Ref)
		if err != nil {
			return err
		}
		if again.Result[0] != '{' {
			t.Fatal("returned result aliases stored data")
		}
		again.RecordVersion = bump(again.RecordVersion)
		checkError(t, p.Operations().CompareAndSet(p.Context(), 3, again), domaincore.ErrInvalidTransition)
		return nil
	}), nil)
}

func TestRepositoryScopeAndEmptyResults(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		v, err := p.Instances().Get(ctx, "other")
		checkError(t, err, domaincore.ErrScopeMismatch)
		if v.ID != "" {
			t.Fatal("foreign instance leaked")
		}
		other := repoInstance(domaincore.RoleLocal)
		other.ID = "other"
		checkError(t, p.Instances().Create(ctx, other), domaincore.ErrScopeMismatch)
		_, err = p.Wallets().Get(ctx, repoWallet("missing").Ref)
		checkError(t, err, domaincore.ErrNotFound)
		list, err := p.Wallets().List(ctx, storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{Limit: 10}})
		checkError(t, err, nil)
		if list == nil || len(list) != 0 {
			t.Fatal("empty List contract violated")
		}
		list, err = p.Wallets().List(ctx, storagemodel.WalletQuery{InstanceID: "other", Page: storagemodel.PageRequest{Limit: 10}})
		checkError(t, err, domaincore.ErrScopeMismatch)
		if list != nil {
			t.Fatal("foreign list leaked")
		}
		_, err = p.Wallets().List(ctx, storagemodel.WalletQuery{InstanceID: "instance-1"})
		checkError(t, err, domaincore.ErrInvalidArgument)
		if err := p.Wallets().Create(ctx, repoWallet("wallet-1")); err != nil {
			return err
		}
		if err := p.Operations().Create(ctx, repoOperation("op-1")); err != nil {
			return err
		}
		wrong := repoOperation("op-1").Ref
		wrong.Scope.WalletID = "wallet-1"
		_, err = p.Operations().Get(ctx, wrong)
		checkError(t, err, domaincore.ErrNotFound)
		ops, err := p.Operations().List(ctx, storagemodel.OperationQuery{Scope: wrong.Scope, Page: storagemodel.PageRequest{Limit: 10}})
		checkError(t, err, nil)
		if ops == nil || len(ops) != 0 {
			t.Fatal("empty wallet scope read instance operations")
		}
		return nil
	}), nil)
}

func TestRepositoryPaginationIsScopedAndStable(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		for _, id := range []string{"c", "A", "b"} {
			if err := p.Wallets().Create(p.Context(), repoWallet(id)); err != nil {
				return err
			}
			if err := p.Operations().Create(p.Context(), repoOperation(id)); err != nil {
				return err
			}
		}
		return nil
	}), nil)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		w, err := p.Wallets().List(p.Context(), storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{Limit: 2}})
		if err != nil {
			return err
		}
		if len(w) != 2 || w[0].Ref.WalletID != "A" || w[1].Ref.WalletID != "b" {
			t.Fatal("first wallet page wrong")
		}
		w, err = p.Wallets().List(p.Context(), storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{AfterID: "b", Limit: 2}})
		if err != nil {
			return err
		}
		if len(w) != 1 || w[0].Ref.WalletID != "c" {
			t.Fatal("second wallet page wrong")
		}
		o, err := p.Operations().List(p.Context(), storagemodel.OperationQuery{Scope: repoOperation("").Ref.Scope, Page: storagemodel.PageRequest{AfterID: "A", Limit: 1}})
		if err != nil {
			return err
		}
		if len(o) != 1 || o[0].Ref.OperationID != "b" {
			t.Fatal("operation cursor wrong")
		}
		return nil
	}), nil)
}

func TestRepositoryRoleAndImmutableUpdates(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RolePolicy)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		w := repoWallet("wallet-1")
		checkError(t, p.Wallets().Create(ctx, w), domaincore.ErrInvalidArgument)
		w.Mode = domaincore.WalletMPC2of2
		if err := p.Wallets().Create(ctx, w); err != nil {
			return err
		}
		bad := w
		bad.RecordVersion = bump(w.RecordVersion)
		bad.State = domaincore.WalletActive
		checkError(t, p.Wallets().CompareAndSet(ctx, 1, bad), domaincore.ErrInvalidTransition)
		bad = w
		bad.RecordVersion = bump(w.RecordVersion)
		bad.CreatedAt = bad.CreatedAt.Add(time.Nanosecond)
		checkError(t, p.Wallets().CompareAndSet(ctx, 1, bad), domaincore.ErrImmutableField)
		i, err := p.Instances().Get(ctx, "instance-1")
		if err != nil {
			return err
		}
		i.RecordVersion = bump(i.RecordVersion)
		i.NodeRole = domaincore.RoleLocal
		checkError(t, p.Instances().CompareAndSet(ctx, 2, i), domaincore.ErrImmutableField)
		return nil
	}), nil)
}

func TestCASMissingStaleAndRollback(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	abort := errors.New("abort callback")
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := p.Wallets().Create(p.Context(), repoWallet("rolled-back")); err != nil {
			return err
		}
		return abort
	}), abort)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		w := repoWallet("wallet-1")
		next := w
		next.RecordVersion = bump(next.RecordVersion)
		next.State = domaincore.WalletMaterialStaged
		checkError(t, p.Wallets().CompareAndSet(ctx, 1, next), domaincore.ErrNotFound)
		if err := p.Wallets().Create(ctx, w); err != nil {
			return err
		}
		if err := p.Wallets().CompareAndSet(ctx, 1, next); err != nil {
			return err
		}
		checkError(t, p.Wallets().CompareAndSet(ctx, 1, next), domaincore.ErrVersionConflict)
		_, err := p.Wallets().Get(ctx, repoWallet("rolled-back").Ref)
		checkError(t, err, domaincore.ErrNotFound)
		return nil
	}), nil)
}

func TestTwoStaleWritersOnlyOneCASWins(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	w := repoWallet("wallet-1")
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.Wallets().Create(p.Context(), w) }), nil)
	w.RecordVersion = bump(w.RecordVersion)
	w.State = domaincore.WalletMaterialStaged
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.Wallets().CompareAndSet(p.Context(), 1, w) })
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, domaincore.ErrTransactionInUse) && !errors.Is(err, domaincore.ErrVersionConflict) {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("CAS successes=%d", success)
	}
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.Wallets().CompareAndSet(p.Context(), 1, w) }), domaincore.ErrVersionConflict)
}

func TestIdempotencyGetUsesCompleteKeyAndDeferredAssociation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ref := storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, CallerID: "owner-1", Kind: domaincore.OperationWalletCreate, Key: "request-1"}
		_, err := p.Idempotency().Get(p.Context(), ref)
		checkError(t, err, domaincore.ErrNotFound)
		// Use fixture SQL only to exercise Get.
		if err := writeTransactionFixture(p, "idempotency_records", idempotencyFixture()); err != nil {
			return err
		}
		got, err := p.Idempotency().Get(p.Context(), ref)
		if err != nil {
			return err
		}
		if got.OperationID != "operation-1" {
			t.Fatal("wrong association")
		}
		other := ref
		other.CallerID = "owner-2"
		_, err = p.Idempotency().Get(p.Context(), other)
		checkError(t, err, domaincore.ErrNotFound)
		other = ref
		other.Kind = domaincore.OperationInstanceInit
		_, err = p.Idempotency().Get(p.Context(), other)
		checkError(t, err, domaincore.ErrNotFound)
		return p.Operations().Create(p.Context(), repoOperation("operation-1"))
	}), nil)
}

func TestCorruptRowsNeverBecomeEmptySuccess(t *testing.T) {
	for _, which := range []string{"instance", "wallet-list", "operation", "idempotency", "idempotency-replay"} {
		t.Run(which, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, domaincore.RoleLocal)
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				for _, id := range []string{"a", "b"} {
					if err := p.Wallets().Create(p.Context(), repoWallet(id)); err != nil {
						return err
					}
				}
				return p.Operations().Create(p.Context(), repoOperation("operation-1"))
			}), nil)
			if err := insertFixture(s.db, "idempotency_records", idempotencyFixture()); err != nil {
				t.Fatal(err)
			}
			q := map[string]string{"instance": "UPDATE instance_metadata SET state_version=0", "wallet-list": "UPDATE wallet_metadata SET state='BAD' WHERE wallet_id='b'", "operation": "UPDATE operation_records SET state='BAD'", "idempotency": "UPDATE idempotency_records SET body_hash=zeroblob(32)", "idempotency-replay": "UPDATE idempotency_records SET body_hash=zeroblob(32)"}[which]
			c, err := s.db.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, sqlText := range []string{"PRAGMA ignore_check_constraints=ON", q, "PRAGMA ignore_check_constraints=OFF"} {
				if _, err := c.ExecContext(context.Background(), sqlText); err != nil {
					t.Fatal(err)
				}
			}
			_ = c.Close()
			err = s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				var err error
				switch which {
				case "instance":
					var v storagemodel.InstanceMetadata
					v, err = p.Instances().Get(p.Context(), "instance-1")
					if v.ID != "" {
						t.Fatal("invalid instance leaked")
					}
				case "wallet-list":
					var v []storagemodel.WalletMetadata
					v, err = p.Wallets().List(p.Context(), storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{Limit: 10}})
					if v != nil {
						t.Fatal("partial list leaked")
					}
				case "operation":
					var v storagemodel.OperationRecord
					v, err = p.Operations().Get(p.Context(), repoOperation("operation-1").Ref)
					if v.Ref.OperationID != "" {
						t.Fatal("invalid operation leaked")
					}
				case "idempotency":
					_, err = p.Idempotency().Get(p.Context(), storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, CallerID: "owner-1", Kind: domaincore.OperationWalletCreate, Key: "request-1"})
				case "idempotency-replay":
					var v storagemodel.IdempotencyRecord
					v, err = p.Idempotency().CreateOrGet(p.Context(), repoIdempotency())
					if v != (storagemodel.IdempotencyRecord{}) {
						t.Fatal("corrupt replay returned a record")
					}
				}
				checkError(t, err, domaincore.ErrStorageFailure)
				return nil
			})
			checkError(t, err, domaincore.ErrStorageFailure)
		})
	}
}

type repositoryFaultDriver struct {
	driver.Driver
	mode string
}

func (d repositoryFaultDriver) Open(dsn string) (driver.Conn, error) {
	c, e := d.Driver.Open(dsn)
	if e != nil {
		return nil, e
	}
	return repositoryFaultConnection{c.(physicalConnection), d.mode}, nil
}

type repositoryFaultConnection struct {
	physicalConnection
	mode string
}

func (c repositoryFaultConnection) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	r, err := c.physicalConnection.QueryContext(ctx, q, args)
	if err == nil && c.mode == "iteration" && strings.Contains(q, "FROM main.wallet_metadata WHERE") && strings.Contains(q, "ORDER BY") {
		return &repositoryFaultRows{Rows: r}, nil
	}
	return r, err
}

func (c repositoryFaultConnection) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	r, e := c.physicalConnection.ExecContext(ctx, q, args)
	if e == nil && strings.HasPrefix(q, "UPDATE main.wallet_metadata SET") {
		return repositoryFaultResult{Result: r, mode: c.mode}, nil
	}
	return r, e
}

type repositoryFaultRows struct {
	driver.Rows
	seen bool
}

func (r *repositoryFaultRows) Next(v []driver.Value) error {
	if r.seen {
		return errors.New("SECRET-CANARY-iteration")
	}
	r.seen = true
	return r.Rows.Next(v)
}

type repositoryFaultResult struct {
	driver.Result
	mode string
}

func (r repositoryFaultResult) RowsAffected() (int64, error) {
	switch r.mode {
	case "zero":
		return 0, nil
	case "multiple":
		return 2, nil
	default:
		return 0, errors.New("SECRET-CANARY-row-count")
	}
}

func TestRepositoryFaultsAbortWithoutPartialResults(t *testing.T) {
	for _, mode := range []string{"iteration", "zero", "multiple", "count-error"} {
		t.Run(mode, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			initializeRepo(t, s, domaincore.RoleLocal)
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { return p.Wallets().Create(p.Context(), repoWallet("wallet-1")) }), nil)
			s.db.SetMaxIdleConns(0)
			original := s.connector.native
			s.connector.native = repositoryFaultDriver{original, mode}
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				var err error
				if mode == "iteration" {
					var rows []storagemodel.WalletMetadata
					rows, err = p.Wallets().List(p.Context(), storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{Limit: 10}})
					if rows != nil {
						t.Fatal("partial iteration result leaked")
					}
				} else {
					w := repoWallet("wallet-1")
					w.RecordVersion = bump(w.RecordVersion)
					w.State = domaincore.WalletMaterialStaged
					err = p.Wallets().CompareAndSet(p.Context(), 1, w)
				}
				checkError(t, err, domaincore.ErrStorageFailure)
				if strings.Contains(err.Error(), "CANARY") {
					t.Fatal("driver text leaked")
				}
				return nil
			})
			checkError(t, err, domaincore.ErrStorageFailure)
			s.connector.native = original
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				w, err := p.Wallets().Get(p.Context(), repoWallet("wallet-1").Ref)
				if err == nil && w.Version != 1 {
					t.Fatal("failed update committed")
				}
				return err
			}), nil)
		})
	}
}
