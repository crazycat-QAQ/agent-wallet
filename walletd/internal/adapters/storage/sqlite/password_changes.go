//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type passwordChangeRepository struct{ scope *transactionScope }

var _ storageports.PasswordChangeRepository = (*passwordChangeRepository)(nil)

const passwordChangeColumns = "secret_scope,instance_id,wallet_id,operation_id,previous_version,credential_version,data_key_version,wrapper_hash,created_at"

func (r *passwordChangeRepository) Create(ctx context.Context, v secretmodel.PasswordChangeRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		if _, err := secretParent(ctx, tx, v.Scope); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.password_change_receipts ("+passwordChangeColumns+") VALUES(?,?,?,?,?,?,?,?,?)", v.Scope.Kind, v.Scope.InstanceID, v.Scope.WalletID, v.OperationID, int64(v.PreviousVersion), int64(v.CredentialVersion), int64(v.DataKeyVersion), v.WrapperHash[:], v.CreatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *passwordChangeRepository) Get(ctx context.Context, scope secretmodel.SecretScope, id domaincore.OperationID) (result secretmodel.PasswordChangeRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if scope.Validate() != nil || !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		if _, err := secretParent(ctx, tx, scope); err != nil {
			return err
		}
		var v secretmodel.PasswordChangeRecord
		var previous, current, key int64
		var hash []byte
		var at string
		err := tx.QueryRowContext(ctx, "SELECT "+passwordChangeColumns+" FROM main.password_change_receipts WHERE secret_scope=? AND instance_id=? AND wallet_id=? AND operation_id=?", scope.Kind, scope.InstanceID, scope.WalletID, id).Scan(&v.Scope.Kind, &v.Scope.InstanceID, &v.Scope.WalletID, &v.OperationID, &previous, &current, &key, &hash, &at)
		if err != nil {
			return rowError(err)
		}
		if previous <= 0 || current <= 0 || key <= 0 || len(hash) != 32 || v.Scope != scope || v.OperationID != id {
			return domaincore.ErrStorageFailure
		}
		v.PreviousVersion = domaincore.StateVersion(previous)
		v.CredentialVersion = domaincore.StateVersion(current)
		v.DataKeyVersion = secretmodel.DataKeyVersion(key)
		copy(v.WrapperHash[:], hash)
		v.CreatedAt, err = storedTime(at)
		if err != nil || v.Validate() != nil {
			return domaincore.ErrStorageFailure
		}
		result = v
		return nil
	})
	if err != nil {
		return secretmodel.PasswordChangeRecord{}, err
	}
	return result, nil
}

func (r *passwordChangeRepository) CleanupComplete(ctx context.Context, s secretmodel.SecretScope, id domaincore.OperationID) (bool, error) {
	var complete bool
	e := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if s.Validate() != nil || !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		return rowError(tx.QueryRowContext(ctx, `SELECT r.credential_version <= COALESCE(c.through_version,0) FROM main.password_change_receipts r
		  LEFT JOIN main.protector_cleanup c USING(secret_scope,instance_id,wallet_id)
		  WHERE r.secret_scope=? AND r.instance_id=? AND r.wallet_id=? AND r.operation_id=?`, s.Kind, s.InstanceID, s.WalletID, id).Scan(&complete))
	})
	return complete, e
}
