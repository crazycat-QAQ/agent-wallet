//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

func (r *idempotencyRepository) Get(ctx context.Context, ref storagemodel.IdempotencyRef) (storagemodel.IdempotencyRecord, error) {
	var result storagemodel.IdempotencyRecord
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ref.Validate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, ref.Scope); err != nil {
			return err
		}
		var err error
		result, err = readIdempotency(ctx, tx, ref)
		// Association is deferred until COMMIT; a valid provisional record may
		// refer to an Operation that this same transaction has not inserted yet.
		return err
	})
	if err != nil {
		return storagemodel.IdempotencyRecord{}, err
	}
	return result, nil
}

func readIdempotency(ctx context.Context, tx *sql.Tx, ref storagemodel.IdempotencyRef) (storagemodel.IdempotencyRecord, error) {
	r, err := scanIdempotency(tx.QueryRowContext(ctx, "SELECT "+idempotencyColumns+" FROM "+idempotencyTable(ref.Kind)+" WHERE instance_id=? AND wallet_id=? AND caller_id=? AND kind=? AND idempotency_key=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.CallerID, ref.Kind, ref.Key))
	if err != nil {
		return storagemodel.IdempotencyRecord{}, err
	}
	if r.Ref != ref {
		return storagemodel.IdempotencyRecord{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func (r *idempotencyRepository) CreateOrGet(ctx context.Context, candidate storagemodel.IdempotencyRecord) (storagemodel.IdempotencyRecord, error) {
	var result storagemodel.IdempotencyRecord
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := candidate.Validate(); err != nil {
			return err
		}
		if err := requireOperationScope(ctx, tx, candidate.Ref.Scope); err != nil {
			return err
		}
		current, err := readIdempotency(ctx, tx, candidate.Ref)
		if err == nil {
			if err := current.ValidateReplay(candidate); err != nil {
				return err
			}
			result = current // Preserve the original OperationID and CreatedAt.
			return nil
		}
		if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		// BEGIN IMMEDIATE already holds the writer reservation: another writer
		// cannot insert between this lookup and INSERT. Never replace/upsert an
		// existing association. Unexpected constraints are storage failures.
		ref := candidate.Ref
		inserted, err := tx.ExecContext(ctx, "INSERT INTO "+idempotencyTable(ref.Kind)+" ("+idempotencyColumns+") VALUES(?,?,?,?,?,?,?,?)", ref.Scope.InstanceID, ref.Scope.WalletID, ref.CallerID, ref.Kind, ref.Key, candidate.BodyHash[:], candidate.OperationID, candidate.CreatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return err
		}
		if err := exactlyOne(inserted); err != nil {
			return err
		}
		// The caller may create the Operation later in this same transaction.
		// The deferred composite FK checks its identity/scope/kind at COMMIT.
		result = candidate
		return nil
	})
	if err != nil {
		return storagemodel.IdempotencyRecord{}, err
	}
	return result, nil
}
