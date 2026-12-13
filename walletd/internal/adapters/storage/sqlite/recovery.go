//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type recoveryStore struct{ scope *transactionScope }

func (t *transactionPorts) Recovery() storage.RecoveryRepository { return &recoveryStore{t.scope} }
func recoveryMetadata(raw []byte, ref core.WalletRef, id string) (v model.Metadata, e error) {
	if json.Unmarshal(raw, &v) != nil || v.Validate() != nil || v.Identity.Wallet() != ref || v.ID != id {
		return model.Metadata{}, core.ErrRecoveryPackageInvalid
	}
	return v, nil
}
func readRecoveryMetadata(c context.Context, tx *sql.Tx, ref core.WalletRef, id string) (model.Metadata, error) {
	var raw []byte
	e := tx.QueryRowContext(c, "SELECT metadata FROM recovery_packages_metadata WHERE instance_id=? AND wallet_id=? AND package_id=?", ref.InstanceID, ref.WalletID, id).Scan(&raw)
	if e != nil {
		return model.Metadata{}, rowError(e)
	}
	return recoveryMetadata(raw, ref, id)
}
func (s *recoveryStore) PutPackage(ctx context.Context, v model.Metadata) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if v.Validate() != nil {
			return core.ErrRecoveryPackageInvalid
		}
		ref := v.Identity.Wallet()
		parent, e := requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		if parent.Environment != v.Identity.Environment() || v.Identity.Kind == model.MPC && parent.NodeRole != v.Identity.MPC.Role || v.Identity.Kind == model.LocalHD && parent.NodeRole != core.RoleLocal {
			return core.ErrScopeMismatch
		}
		old, e := readRecoveryMetadata(c, tx, ref, v.ID)
		if e == nil {
			// Keep the first verified receipt and timestamp for an exact publication.
			// A repeated full readback may carry a later valid device attestation.
			a, b := old, v
			a.Placement.VerifiedAt, b.Placement.VerifiedAt = 0, 0
			a.Placement.Verification = identity.SignedPeerEnvelope{}
			b.Placement.Verification = identity.SignedPeerEnvelope{}
			if a != b {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		raw, e := json.Marshal(v)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO recovery_packages_metadata(instance_id,wallet_id,package_id,metadata) VALUES(?,?,?,?)", ref.InstanceID, ref.WalletID, v.ID, raw)
		return insertError(e)
	})
}
func (s *recoveryStore) Package(ctx context.Context, ref core.WalletRef, id string) (v model.Metadata, e error) {
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || !model.ValidID(id) {
			return core.ErrInvalidArgument
		}
		var e error
		v, e = readRecoveryMetadata(c, tx, ref, id)
		return e
	})
	return
}
func (s *recoveryStore) List(ctx context.Context, ref core.WalletRef, after string, limit int) (out []model.Metadata, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || after != "" && !model.ValidID(after) || limit < 1 || limit > 100 {
			return core.ErrInvalidArgument
		}
		rows, e := tx.QueryContext(c, "SELECT package_id,metadata FROM recovery_packages_metadata WHERE instance_id=? AND wallet_id=? AND package_id>? ORDER BY package_id LIMIT ?", ref.InstanceID, ref.WalletID, after, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var raw []byte
			if e = rows.Scan(&id, &raw); e != nil {
				return e
			}
			v, e := recoveryMetadata(raw, ref, id)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return
}

func (s *recoveryStore) RecordVerification(ctx context.Context, v model.Verification) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if e := v.Validate(); e != nil {
			return e
		}
		ref := v.Identity.Wallet()
		meta, e := readRecoveryMetadata(c, tx, ref, v.PackageID)
		if e != nil {
			return e
		}
		if meta.Identity != v.Identity {
			return core.ErrScopeMismatch
		}
		raw, e := json.Marshal(v.Identity)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO backup_verifications(instance_id,wallet_id,operation_id,package_id,body_hash,state,checked_at,identity) VALUES(?,?,?,?,?,?,?,?)", ref.InstanceID, ref.WalletID, v.Operation, v.PackageID, v.BodyHash[:], v.State, v.CheckedAt.Format(businessTimeLayout), raw)
		return insertError(e)
	})
}
func (s *recoveryStore) LatestVerification(ctx context.Context, ref core.WalletRef, id string) (out model.Verification, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var raw, hash []byte
		var stamp string
		e := tx.QueryRowContext(c, "SELECT operation_id,body_hash,state,checked_at,identity FROM backup_verifications WHERE instance_id=? AND wallet_id=? AND package_id=? ORDER BY sequence DESC LIMIT 1", ref.InstanceID, ref.WalletID, id).Scan(&out.Operation, &hash, &out.State, &stamp, &raw)
		if e != nil {
			return rowError(e)
		}
		out.CheckedAt, e = storedTime(stamp)
		if e != nil || len(hash) != 32 || json.Unmarshal(raw, &out.Identity) != nil || out.Identity.Wallet() != ref {
			return core.ErrStorageFailure
		}
		out.PackageID = id
		copy(out.BodyHash[:], hash)
		if out.Validate() != nil {
			return core.ErrStorageFailure
		}
		op, e := readOperation(c, tx, core.OperationRef{Scope: core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}, OperationID: out.Operation})
		if e != nil {
			return e
		}
		var receipt model.Verification
		if op.State != core.OperationSucceeded || json.Unmarshal(op.Result, &receipt) != nil || receipt != out {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
