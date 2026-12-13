//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	modernsqlite "modernc.org/sqlite"
	"time"
)

const instanceColumns = "instance_id,node_role,environment,owner_public_key_version,state,state_version,created_at,updated_at"

const walletColumns = "instance_id,wallet_id,mode,state,state_version,created_at,updated_at"

const operationColumns = "instance_id,wallet_id,operation_id,kind,state,result,error_code,state_version,created_at,updated_at"

const idempotencyColumns = "instance_id,wallet_id,caller_id,kind,idempotency_key,body_hash,operation_id,created_at"

type rowScanner interface{ Scan(...any) error }

func rowError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return domaincore.ErrNotFound
	}
	return err // scope.use maps infrastructure errors without exposing driver text.
}

func storedTime(raw string) (time.Time, error) {
	t, err := time.Parse(businessTimeLayout, raw)
	if err != nil || t.Format(businessTimeLayout) != raw {
		return time.Time{}, domaincore.ErrStorageFailure
	}
	return t, nil
}

func storedVersion(v int64, created, updated string) (domaincore.RecordVersion, error) {
	var r domaincore.RecordVersion
	if v <= 0 {
		return r, domaincore.ErrStorageFailure
	}
	r.Version = domaincore.StateVersion(v)
	var err error
	if r.CreatedAt, err = storedTime(created); err != nil {
		return domaincore.RecordVersion{}, err
	}
	if r.UpdatedAt, err = storedTime(updated); err != nil {
		return domaincore.RecordVersion{}, err
	}
	if r.Validate() != nil {
		return domaincore.RecordVersion{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func scanInstance(row rowScanner) (storagemodel.InstanceMetadata, error) {
	var r storagemodel.InstanceMetadata
	var version, owner int64
	var created, updated string
	if err := row.Scan(&r.ID, &r.NodeRole, &r.Environment, &owner, &r.State, &version, &created, &updated); err != nil {
		return r, rowError(err)
	}
	if owner < 0 {
		return storagemodel.InstanceMetadata{}, domaincore.ErrStorageFailure
	}
	r.OwnerPublicKeyVersion = uint64(owner)
	var err error
	r.RecordVersion, err = storedVersion(version, created, updated)
	if err != nil || r.Validate() != nil {
		return storagemodel.InstanceMetadata{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func scanWallet(row rowScanner) (storagemodel.WalletMetadata, error) {
	var r storagemodel.WalletMetadata
	var version int64
	var created, updated string
	if err := row.Scan(&r.Ref.InstanceID, &r.Ref.WalletID, &r.Mode, &r.State, &version, &created, &updated); err != nil {
		return r, rowError(err)
	}
	var err error
	r.RecordVersion, err = storedVersion(version, created, updated)
	if err != nil || r.Validate() != nil {
		return storagemodel.WalletMetadata{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func scanOperation(row rowScanner) (storagemodel.OperationRecord, error) {
	var r storagemodel.OperationRecord
	var version int64
	var created, updated string
	if err := row.Scan(&r.Ref.Scope.InstanceID, &r.Ref.Scope.WalletID, &r.Ref.OperationID, &r.Kind, &r.State, &r.Result, &r.ErrorCode, &version, &created, &updated); err != nil {
		return r, rowError(err)
	}
	var err error
	r.RecordVersion, err = storedVersion(version, created, updated)
	if err != nil || r.Validate() != nil {
		return storagemodel.OperationRecord{}, domaincore.ErrStorageFailure
	}
	r.Result = bytes.Clone(r.Result)
	return r, nil
}

func scanIdempotency(row rowScanner) (storagemodel.IdempotencyRecord, error) {
	var r storagemodel.IdempotencyRecord
	var hash []byte
	var created string
	if err := row.Scan(&r.Ref.Scope.InstanceID, &r.Ref.Scope.WalletID, &r.Ref.CallerID, &r.Ref.Kind, &r.Ref.Key, &hash, &r.OperationID, &created); err != nil {
		return r, rowError(err)
	}
	if len(hash) != len(r.BodyHash) {
		return storagemodel.IdempotencyRecord{}, domaincore.ErrStorageFailure
	}
	copy(r.BodyHash[:], hash)
	var err error
	r.CreatedAt, err = storedTime(created)
	if err != nil || r.Validate() != nil {
		return storagemodel.IdempotencyRecord{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

// Only instance ownership discovery is unscoped: this bounded infrastructure
// query validates the single-instance invariant before any business object read.
// It never returns another instance's metadata to the caller.
func instanceIdentity(ctx context.Context, tx *sql.Tx) (id domaincore.InstanceID, err error) {
	if reads := peerReads(ctx); reads != nil && reads.instance != nil {
		return reads.instance.ID, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT instance_id,singleton FROM main.instance_metadata LIMIT 2")
	if err != nil {
		return "", err
	}
	defer func() {
		if e := rows.Close(); err == nil && e != nil {
			err = e
		}
	}()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", domaincore.ErrNotFound
	}
	var singleton int
	if err := rows.Scan(&id, &singleton); err != nil {
		return "", err
	}
	if !id.Valid() || singleton != 1 || rows.Next() {
		return "", domaincore.ErrStorageFailure
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return id, nil
}

func requireInstance(ctx context.Context, tx *sql.Tx, id domaincore.InstanceID) (storagemodel.InstanceMetadata, error) {
	reads := peerReads(ctx)
	if reads != nil && reads.instance != nil {
		if reads.instance.ID != id {
			return storagemodel.InstanceMetadata{}, domaincore.ErrScopeMismatch
		}
		return *reads.instance, nil
	}
	owner, err := instanceIdentity(ctx, tx)
	if err != nil {
		return storagemodel.InstanceMetadata{}, err
	}
	if owner != id {
		return storagemodel.InstanceMetadata{}, domaincore.ErrScopeMismatch
	}
	r, err := scanInstance(tx.QueryRowContext(ctx, "SELECT "+instanceColumns+" FROM main.instance_metadata WHERE singleton=1 AND instance_id=?", id))
	if errors.Is(err, domaincore.ErrNotFound) {
		return storagemodel.InstanceMetadata{}, domaincore.ErrStorageFailure
	}
	if err != nil {
		return storagemodel.InstanceMetadata{}, err
	}
	if r.ID != id {
		return storagemodel.InstanceMetadata{}, domaincore.ErrStorageFailure
	}
	if reads != nil {
		reads.instance = &r
	}
	return r, nil
}

func readWallet(ctx context.Context, tx *sql.Tx, ref domaincore.WalletRef, parent storagemodel.InstanceMetadata) (storagemodel.WalletMetadata, error) {
	reads := peerReads(ctx)
	if reads != nil && reads.wallet != nil && reads.wallet.Ref == ref {
		if reads.wallet.ValidateForInstance(parent) != nil {
			return storagemodel.WalletMetadata{}, domaincore.ErrStorageFailure
		}
		return *reads.wallet, nil
	}
	r, err := scanWallet(tx.QueryRowContext(ctx, "SELECT "+walletColumns+" FROM main.wallet_metadata WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID))
	if err != nil {
		return storagemodel.WalletMetadata{}, err
	}
	if r.Ref != ref || r.ValidateForInstance(parent) != nil {
		return storagemodel.WalletMetadata{}, domaincore.ErrStorageFailure
	}
	if reads != nil {
		reads.wallet = &r
	}
	return r, nil
}

func requireOperationScope(ctx context.Context, tx *sql.Tx, scope domaincore.OperationScope) error {
	parent, err := requireInstance(ctx, tx, scope.InstanceID)
	if err != nil {
		return err
	}
	if scope.WalletID != "" {
		_, err = readWallet(ctx, tx, domaincore.WalletRef{InstanceID: scope.InstanceID, WalletID: scope.WalletID}, parent)
	}
	return err
}

func readOperation(ctx context.Context, tx *sql.Tx, ref domaincore.OperationRef) (storagemodel.OperationRecord, error) {
	r, err := scanOperation(tx.QueryRowContext(ctx, "SELECT "+operationColumns+" FROM main.operation_records WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID))
	if errors.Is(err, domaincore.ErrNotFound) {
		available, e := authenticatedOperationsAvailable(ctx, tx)
		if e != nil {
			return storagemodel.OperationRecord{}, e
		}
		if available {
			r, err = scanOperation(tx.QueryRowContext(ctx, "SELECT "+operationColumns+" FROM main.authenticated_operation_records WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID))
		}
	}
	if err != nil {
		return storagemodel.OperationRecord{}, err
	}
	if r.Ref != ref {
		return storagemodel.OperationRecord{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func validExpectedVersion(v domaincore.StateVersion) error {
	if v == 0 || uint64(v) >= domaincore.MaxVersion {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func insertError(err error) error {
	var se *modernsqlite.Error
	if errors.As(err, &se) && (se.Code() == 1555 || se.Code() == 2067) {
		return domaincore.ErrAlreadyExists
	}
	return err // Unexpected CHECK/FK/schema failures remain storage failures.
}

func exactlyOne(result sql.Result) error {
	if result == nil {
		return domaincore.ErrStorageFailure
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func nonNullResult(value []byte) []byte {
	if value == nil {
		return []byte{}
	}
	return bytes.Clone(value)
}
