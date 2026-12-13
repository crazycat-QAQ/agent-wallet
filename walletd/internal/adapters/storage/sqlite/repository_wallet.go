//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

func (r *walletRepository) Create(ctx context.Context, data storagemodel.WalletMetadata) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := data.ValidateCreate(); err != nil {
			return err
		}
		parent, err := requireInstance(ctx, tx, data.Ref.InstanceID)
		if err != nil {
			return err
		}
		if err := data.ValidateForInstance(parent); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.wallet_metadata ("+walletColumns+") VALUES(?,?,?,?,?,?,?)", data.Ref.InstanceID, data.Ref.WalletID, data.Mode, data.State, int64(data.Version), data.CreatedAt.UTC().Format(businessTimeLayout), data.UpdatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *walletRepository) Get(ctx context.Context, ref domaincore.WalletRef) (storagemodel.WalletMetadata, error) {
	var result storagemodel.WalletMetadata
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ref.Validate(); err != nil {
			return err
		}
		parent, err := requireInstance(ctx, tx, ref.InstanceID)
		if err != nil {
			return err
		}
		result, err = readWallet(ctx, tx, ref, parent)
		return err
	})
	if err != nil {
		return storagemodel.WalletMetadata{}, err
	}
	return result, nil
}

func (r *walletRepository) List(ctx context.Context, query storagemodel.WalletQuery) ([]storagemodel.WalletMetadata, error) {
	result := make([]storagemodel.WalletMetadata, 0)
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) (err error) {
		if err := query.Validate(); err != nil {
			return err
		}
		parent, err := requireInstance(ctx, tx, query.InstanceID)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+walletColumns+" FROM main.wallet_metadata WHERE instance_id=? AND wallet_id>? ORDER BY wallet_id LIMIT ?", query.InstanceID, query.Page.AfterID, query.Page.Limit)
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
			v, err := scanWallet(rows)
			if err != nil {
				return err
			}
			if v.Ref.InstanceID != query.InstanceID || string(v.Ref.WalletID) <= last || v.ValidateForInstance(parent) != nil || len(result) >= int(query.Page.Limit) {
				return domaincore.ErrStorageFailure
			}
			last = string(v.Ref.WalletID)
			result = append(result, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *walletRepository) CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.WalletMetadata) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		parent, err := requireInstance(ctx, tx, next.Ref.InstanceID)
		if err != nil {
			return err
		}
		if err := next.ValidateForInstance(parent); err != nil {
			return err
		}
		current, err := readWallet(ctx, tx, next.Ref, parent)
		if err != nil {
			return err
		}
		if err := current.ValidateUpdate(expected, next); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "UPDATE main.wallet_metadata SET state=?,state_version=?,updated_at=? WHERE instance_id=? AND wallet_id=? AND state_version=?", next.State, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.Ref.InstanceID, next.Ref.WalletID, int64(expected))
		if err != nil {
			return err
		}
		return exactlyOne(result)
	})
}
