//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type instanceIdentityRepository struct{ scope *transactionScope }

var _ storageports.InstanceIdentityRepository = (*instanceIdentityRepository)(nil)

func (r *instanceIdentityRepository) CreateBinding(ctx context.Context, v identitymodel.InstanceInitBinding) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		p, err := requireInstance(ctx, tx, v.Intent.InstanceID)
		if err != nil {
			return err
		}
		if p.NodeRole != v.Intent.NodeRole || p.Environment != v.Intent.Environment {
			return domaincore.ErrScopeMismatch
		}
		if p.State != domaincore.InstanceUninitialized || p.OwnerPublicKeyVersion != 0 {
			return domaincore.ErrInvalidTransition
		}
		op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: p.ID}, OperationID: v.Intent.OperationID})
		if err != nil {
			return err
		}
		if op.Kind != domaincore.OperationInstanceInit || op.State != domaincore.OperationRunning {
			return domaincore.ErrInvalidTransition
		}
		if v.CreatedAt.Before(op.CreatedAt) {
			return domaincore.ErrInvalidArgument
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.instance_init_bindings(instance_id,operation_id,owner_public_key,body_hash,created_at) VALUES(?,?,?,?,?)", p.ID, v.Intent.OperationID, v.Intent.OwnerPublicKey[:], v.BodyHash[:], v.CreatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func readInitBinding(ctx context.Context, tx *sql.Tx, p storagemodel.InstanceMetadata) (identitymodel.InstanceInitBinding, error) {
	var v identitymodel.InstanceInitBinding
	var public, hash []byte
	var at string
	v.Intent.InstanceInitParameters = identitymodel.InstanceInitParameters{InstanceID: p.ID, NodeRole: p.NodeRole, Environment: p.Environment}
	err := tx.QueryRowContext(ctx, "SELECT operation_id,owner_public_key,body_hash,created_at FROM main.instance_init_bindings WHERE instance_id=?", p.ID).Scan(&v.Intent.OperationID, &public, &hash, &at)
	if err != nil {
		return identitymodel.InstanceInitBinding{}, rowError(err)
	}
	if len(public) != 32 || len(hash) != 32 {
		return identitymodel.InstanceInitBinding{}, domaincore.ErrStorageFailure
	}
	copy(v.Intent.OwnerPublicKey[:], public)
	copy(v.BodyHash[:], hash)
	v.CreatedAt, err = storedTime(at)
	if err != nil || v.Validate() != nil {
		return identitymodel.InstanceInitBinding{}, domaincore.ErrStorageFailure
	}
	op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: p.ID}, OperationID: v.Intent.OperationID})
	if err != nil || op.Kind != domaincore.OperationInstanceInit || v.CreatedAt.Before(op.CreatedAt) {
		return identitymodel.InstanceInitBinding{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func (r *instanceIdentityRepository) GetBinding(ctx context.Context, id domaincore.InstanceID) (result identitymodel.InstanceInitBinding, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		p, e := requireInstance(ctx, tx, id)
		if e != nil {
			return e
		}
		result, e = readInitBinding(ctx, tx, p)
		return e
	})
	if err != nil {
		return identitymodel.InstanceInitBinding{}, err
	}
	return result, nil
}

func (r *instanceIdentityRepository) CreateIdentity(ctx context.Context, v identitymodel.InstanceIdentityRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		p, err := requireInstance(ctx, tx, v.InstanceID)
		if err != nil {
			return err
		}
		if p.State != domaincore.InstanceUninitialized || p.OwnerPublicKeyVersion != 0 {
			return domaincore.ErrInvalidTransition
		}
		b, err := readInitBinding(ctx, tx, p)
		if err != nil {
			return err
		}
		if b.Intent.OperationID != v.OperationID {
			return domaincore.ErrScopeMismatch
		}
		op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: p.ID}, OperationID: v.OperationID})
		if err != nil {
			return err
		}
		if op.State != domaincore.OperationRunning {
			return domaincore.ErrInvalidTransition
		}
		if v.CreatedAt.Before(b.CreatedAt) || v.DevicePublicKey == b.Intent.OwnerPublicKey || v.AuditPublicKey == b.Intent.OwnerPublicKey {
			return domaincore.ErrInvalidArgument
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.instance_initial_identities(instance_id,operation_id,device_public_key,device_key_id,audit_public_key,audit_key_id,owner_command_hash,created_at) VALUES(?,?,?,?,?,?,?,?)", v.InstanceID, v.OperationID, v.DevicePublicKey[:], v.DeviceKeyID[:], v.AuditPublicKey[:], v.AuditKeyID[:], v.OwnerCommandHash[:], v.CreatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *instanceIdentityRepository) GetIdentity(ctx context.Context, id domaincore.InstanceID) (result identitymodel.InstanceIdentityRecord, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		p, e := requireInstance(ctx, tx, id)
		if e != nil {
			return e
		}
		var v identitymodel.InstanceIdentityRecord
		var dp, dk, ap, ak, hash []byte
		var at string
		v.InstanceID = id
		e = tx.QueryRowContext(ctx, "SELECT operation_id,device_public_key,device_key_id,audit_public_key,audit_key_id,owner_command_hash,created_at FROM main.instance_initial_identities WHERE instance_id=?", id).Scan(&v.OperationID, &dp, &dk, &ap, &ak, &hash, &at)
		if e != nil {
			return rowError(e)
		}
		for _, raw := range [][]byte{dp, dk, ap, ak, hash} {
			if len(raw) != 32 {
				return domaincore.ErrStorageFailure
			}
		}
		copy(v.DevicePublicKey[:], dp)
		copy(v.DeviceKeyID[:], dk)
		copy(v.AuditPublicKey[:], ap)
		copy(v.AuditKeyID[:], ak)
		copy(v.OwnerCommandHash[:], hash)
		v.CreatedAt, e = storedTime(at)
		if e != nil || v.Validate() != nil {
			return domaincore.ErrStorageFailure
		}
		b, e := readInitBinding(ctx, tx, p)
		if e != nil || b.Intent.OperationID != v.OperationID || v.CreatedAt.Before(b.CreatedAt) || v.DevicePublicKey == b.Intent.OwnerPublicKey || v.AuditPublicKey == b.Intent.OwnerPublicKey {
			return domaincore.ErrStorageFailure
		}
		result = v
		return nil
	})
	if err != nil {
		return identitymodel.InstanceIdentityRecord{}, err
	}
	return result, nil
}
