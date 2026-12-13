//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

func (r *operationRepository) Create(ctx context.Context, data storagemodel.OperationRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := data.ValidateCreate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, data.Ref.Scope); err != nil {
			return err
		}
		exists, err := operationIDExists(ctx, tx, data.Ref)
		if err != nil {
			return err
		}
		if exists {
			return domaincore.ErrAlreadyExists
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO "+operationTable(data.Kind)+" ("+operationColumns+") VALUES(?,?,?,?,?,?,?,?,?,?)", data.Ref.Scope.InstanceID, data.Ref.Scope.WalletID, data.Ref.OperationID, data.Kind, data.State, nonNullResult(data.Result), data.ErrorCode, int64(data.Version), data.CreatedAt.UTC().Format(businessTimeLayout), data.UpdatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *operationRepository) Get(ctx context.Context, ref domaincore.OperationRef) (storagemodel.OperationRecord, error) {
	var result storagemodel.OperationRecord
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ref.Validate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, ref.Scope); err != nil {
			return err
		}
		var err error
		result, err = readOperation(ctx, tx, ref)
		return err
	})
	if err != nil {
		return storagemodel.OperationRecord{}, err
	}
	return result, nil
}

func (r *operationRepository) List(ctx context.Context, query storagemodel.OperationQuery) ([]storagemodel.OperationRecord, error) {
	result := make([]storagemodel.OperationRecord, 0)
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) (err error) {
		if err := query.Validate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, query.Scope); err != nil {
			return err
		}
		source := "main.operation_records"
		available, err := authenticatedOperationsAvailable(ctx, tx)
		if err != nil {
			return err
		}
		if available {
			source = "(SELECT " + operationColumns + " FROM main.operation_records UNION ALL SELECT " + operationColumns + " FROM main.authenticated_operation_records)"
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+operationColumns+" FROM "+source+" WHERE instance_id=? AND wallet_id=? AND operation_id>? ORDER BY operation_id LIMIT ?", query.Scope.InstanceID, query.Scope.WalletID, query.Page.AfterID, query.Page.Limit)
		if err != nil {
			return err
		}
		defer func() {
			if e := rows.Close(); err == nil && e != nil {
				err = e
			}
		}()
		last := query.Page.AfterID
		for rows.Next() {
			v, err := scanOperation(rows)
			if err != nil {
				return err
			}
			if v.Ref.Scope != query.Scope || string(v.Ref.OperationID) <= last || len(result) >= int(query.Page.Limit) {
				return domaincore.ErrStorageFailure
			}
			last = string(v.Ref.OperationID)
			result = append(result, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *operationRepository) CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.OperationRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, next.Ref.Scope); err != nil {
			return err
		}
		current, err := readOperation(ctx, tx, next.Ref)
		if err != nil {
			return err
		}
		if err := current.ValidateUpdate(expected, next); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "UPDATE "+operationTable(next.Kind)+" SET state=?,result=?,error_code=?,state_version=?,updated_at=? WHERE instance_id=? AND wallet_id=? AND operation_id=? AND kind=? AND state_version=?", next.State, nonNullResult(next.Result), next.ErrorCode, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.Ref.Scope.InstanceID, next.Ref.Scope.WalletID, next.Ref.OperationID, next.Kind, int64(expected))
		if err != nil {
			return err
		}
		return exactlyOne(result)
	})
}
