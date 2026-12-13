//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

func (r *instanceRepository) Create(ctx context.Context, data storagemodel.InstanceMetadata) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := data.ValidateCreate(); err != nil {
			return err
		}
		_, err := requireInstance(ctx, tx, data.ID)
		if err == nil {
			return domaincore.ErrAlreadyExists
		}
		if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.instance_metadata ("+instanceColumns+") VALUES(?,?,?,?,?,?,?,?)", data.ID, data.NodeRole, data.Environment, int64(data.OwnerPublicKeyVersion), data.State, int64(data.Version), data.CreatedAt.UTC().Format(businessTimeLayout), data.UpdatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *instanceRepository) Get(ctx context.Context, id domaincore.InstanceID) (storagemodel.InstanceMetadata, error) {
	var result storagemodel.InstanceMetadata
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		var err error
		result, err = requireInstance(ctx, tx, id)
		return err
	})
	if err != nil {
		return storagemodel.InstanceMetadata{}, err
	}
	return result, nil
}

func (r *instanceRepository) CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.InstanceMetadata) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		current, err := requireInstance(ctx, tx, next.ID)
		if err != nil {
			return err
		}
		if err := current.ValidateUpdate(expected, next); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "UPDATE main.instance_metadata SET owner_public_key_version=?,state=?,state_version=?,updated_at=? WHERE singleton=1 AND instance_id=? AND state_version=?", int64(next.OwnerPublicKeyVersion), next.State, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.ID, int64(expected))
		if err != nil {
			return err
		}
		// Missing/stale were distinguished above in this BEGIN IMMEDIATE
		// transaction. Zero/multiple rows here violate an invariant, not success.
		return exactlyOne(result)
	})
}
