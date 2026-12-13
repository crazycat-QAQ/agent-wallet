//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type localHDRepository struct{ scope *transactionScope }

var _ storageports.LocalHDRepository = (*localHDRepository)(nil)

const creationColumns = "instance_id,creation_id,wallet_id,key_ref,kind,created_at"

func (r *localHDRepository) CheckRootCoverage(ctx context.Context, id domaincore.InstanceID) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		parent, err := requireInstance(ctx, tx, id)
		if err != nil {
			return err
		}
		if parent.NodeRole != domaincore.RoleLocal || parent.State != domaincore.InstanceInitialized {
			return domaincore.ErrInvalidTransition
		}
		var missing bool
		err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.wallet_metadata w LEFT JOIN main.local_hd_roots r ON r.instance_id=w.instance_id AND r.wallet_id=w.wallet_id WHERE w.instance_id=? AND w.mode='local_hd' AND r.wallet_id IS NULL)", id).Scan(&missing)
		if err != nil {
			return err
		}
		if missing {
			return domaincore.ErrStorageFailure
		}
		return nil
	})
}

func scanCreation(row rowScanner) (v walletmodel.LocalHDCreation, err error) {
	var created string
	err = row.Scan(&v.Binding.Ref.InstanceID, &v.CreationID, &v.Binding.Ref.WalletID, &v.Binding.KeyRef, &v.Kind, &created)
	if err != nil {
		return walletmodel.LocalHDCreation{}, rowError(err)
	}
	v.CreatedAt, err = storedTime(created)
	if err != nil || v.Validate() != nil {
		return walletmodel.LocalHDCreation{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func readCreation(ctx context.Context, tx *sql.Tx, id domaincore.InstanceID, creation domaincore.OperationID) (walletmodel.LocalHDCreation, error) {
	v, err := scanCreation(tx.QueryRowContext(ctx, "SELECT "+creationColumns+" FROM main.local_hd_creations WHERE instance_id=? AND creation_id=?", id, creation))
	if err != nil {
		return walletmodel.LocalHDCreation{}, err
	}
	if v.Binding.Ref.InstanceID != id || v.CreationID != creation {
		return walletmodel.LocalHDCreation{}, domaincore.ErrStorageFailure
	}
	op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: id}, OperationID: creation})
	if err != nil {
		return walletmodel.LocalHDCreation{}, err
	}
	if op.Kind != domaincore.OperationWalletCreate || !op.CreatedAt.Equal(v.CreatedAt) {
		return walletmodel.LocalHDCreation{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func (r *localHDRepository) CreateReservation(ctx context.Context, v walletmodel.LocalHDCreation) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		parent, err := requireInstance(ctx, tx, v.Binding.Ref.InstanceID)
		if err != nil {
			return err
		}
		if parent.NodeRole != domaincore.RoleLocal || parent.State != domaincore.InstanceInitialized {
			return domaincore.ErrInvalidTransition
		}
		op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: parent.ID}, OperationID: v.CreationID})
		if err != nil {
			return err
		}
		if op.Kind != domaincore.OperationWalletCreate || op.State != domaincore.OperationRunning || !op.CreatedAt.Equal(v.CreatedAt) {
			return domaincore.ErrInvalidArgument
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.local_hd_creations ("+creationColumns+") VALUES(?,?,?,?,?,?)", parent.ID, v.CreationID, v.Binding.Ref.WalletID, v.Binding.KeyRef, v.Kind, v.CreatedAt.UTC().Format(businessTimeLayout))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *localHDRepository) GetReservation(ctx context.Context, id domaincore.InstanceID, creation domaincore.OperationID) (result walletmodel.LocalHDCreation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() || !creation.Valid() {
			return domaincore.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, id); e != nil {
			return e
		}
		var e error
		result, e = readCreation(ctx, tx, id, creation)
		return e
	})
	if err != nil {
		return walletmodel.LocalHDCreation{}, err
	}
	return result, nil
}

const rootColumns = "creation_id,backend_id,curve,public_key,chain_code,wordlist,encoding_version,has_passphrase,data_key_version"

func readHDRoot(ctx context.Context, tx *sql.Tx, ref domaincore.WalletRef) (v walletmodel.LocalHDRootRecord, err error) {
	var creation domaincore.OperationID
	var keyRef string
	var public, chain []byte
	var encoding, phrase, key int64
	err = tx.QueryRowContext(ctx, "SELECT key_ref,"+rootColumns+" FROM main.local_hd_roots WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&keyRef, &creation, &v.BackendID, &v.Root.Curve, &public, &chain, &v.Encoding.Wordlist, &encoding, &phrase, &key)
	if err != nil {
		return walletmodel.LocalHDRootRecord{}, rowError(err)
	}
	if len(public) != 33 || len(chain) != 32 || encoding != 1 || (phrase != 0 && phrase != 1) || key <= 0 {
		return walletmodel.LocalHDRootRecord{}, domaincore.ErrStorageFailure
	}
	copy(v.Root.PublicKey[:], public)
	copy(v.Root.ChainCode[:], chain)
	v.Encoding.Version = uint32(encoding)
	v.HasPassphrase = phrase == 1
	v.DataKeyVersion = secretmodel.DataKeyVersion(key)
	v.Creation, err = readCreation(ctx, tx, ref.InstanceID, creation)
	if err != nil {
		return walletmodel.LocalHDRootRecord{}, err
	}
	if v.Validate() != nil || v.Creation.Binding.Ref != ref || v.Creation.Binding.KeyRef != keyRef {
		return walletmodel.LocalHDRootRecord{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func (r *localHDRepository) CreateRoot(ctx context.Context, v walletmodel.LocalHDRootRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.Validate(); err != nil {
			return err
		}
		ref := v.Creation.Binding.Ref
		parent, err := requireInstance(ctx, tx, ref.InstanceID)
		if err != nil {
			return err
		}
		wallet, err := readWallet(ctx, tx, ref, parent)
		if err != nil {
			return err
		}
		if parent.NodeRole != domaincore.RoleLocal || wallet.Mode != domaincore.WalletLocalHD || wallet.State != domaincore.WalletMaterialStaged {
			return domaincore.ErrInvalidTransition
		}
		creation, err := readCreation(ctx, tx, ref.InstanceID, v.Creation.CreationID)
		if err != nil {
			return err
		}
		if creation != v.Creation {
			return domaincore.ErrImmutableField
		}
		if err = checkMPCRoot(ctx, tx, ref.InstanceID, v.Root.PublicKey, sha256.Sum256(v.Root.ChainCode[:])); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.local_hd_roots (instance_id,wallet_id,key_ref,"+rootColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ref.InstanceID, ref.WalletID, v.Creation.Binding.KeyRef, v.Creation.CreationID, v.BackendID, v.Root.Curve, v.Root.PublicKey[:], v.Root.ChainCode[:], v.Encoding.Wordlist, int64(v.Encoding.Version), v.HasPassphrase, int64(v.DataKeyVersion))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *localHDRepository) GetRoot(ctx context.Context, ref domaincore.WalletRef) (result walletmodel.LocalHDRootRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return domaincore.ErrInvalidArgument
		}
		parent, e := requireInstance(ctx, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		wallet, e := readWallet(ctx, tx, ref, parent)
		if e != nil {
			return e
		}
		if wallet.Mode != domaincore.WalletLocalHD || parent.NodeRole != domaincore.RoleLocal {
			return domaincore.ErrScopeMismatch
		}
		result, e = readHDRoot(ctx, tx, ref)
		return e
	})
	if err != nil {
		return walletmodel.LocalHDRootRecord{}, err
	}
	return result, nil
}

func (r *localHDRepository) FindRoot(ctx context.Context, id domaincore.InstanceID, root walletmodel.LocalHDRootIdentity) (result walletmodel.LocalHDRootRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() || root.Validate() != nil {
			return domaincore.ErrInvalidArgument
		}
		parent, e := requireInstance(ctx, tx, id)
		if e != nil {
			return e
		}
		var walletID domaincore.WalletID
		e = tx.QueryRowContext(ctx, "SELECT wallet_id FROM main.local_hd_roots WHERE instance_id=? AND curve=? AND public_key=? AND chain_code=?", id, root.Curve, root.PublicKey[:], root.ChainCode[:]).Scan(&walletID)
		if e != nil {
			return rowError(e)
		}
		ref := domaincore.WalletRef{InstanceID: id, WalletID: walletID}
		wallet, e := readWallet(ctx, tx, ref, parent)
		if e != nil {
			return e
		}
		if wallet.Mode != domaincore.WalletLocalHD || parent.NodeRole != domaincore.RoleLocal {
			return domaincore.ErrStorageFailure
		}
		result, e = readHDRoot(ctx, tx, ref)
		if e == nil && result.Root != root {
			return domaincore.ErrStorageFailure
		}
		return e
	})
	if err != nil {
		return walletmodel.LocalHDRootRecord{}, err
	}
	return result, nil
}
