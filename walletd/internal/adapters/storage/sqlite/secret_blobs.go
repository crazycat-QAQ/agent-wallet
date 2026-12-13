//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

const blobKeyColumns = "secret_scope,instance_id,wallet_id,secret_type,logical_key"

const blobPredicate = "secret_scope=? AND instance_id=? AND wallet_id=? AND secret_type=? AND logical_key=?"

const blobColumns = "envelope_version,cipher_algorithm,data_key_version,purpose,nonce,ciphertext,aad_hash"

const blobAssignments = "envelope_version=?,cipher_algorithm=?,data_key_version=?,purpose=?,nonce=?,ciphertext=?,aad_hash=?"

func blobKeyArgs(k secretmodel.SecretKey) []any {
	return []any{k.Scope.Kind, k.Scope.InstanceID, k.Scope.WalletID, k.Type, k.LogicalKey}
}

func readBlob(ctx context.Context, tx *sql.Tx, k secretmodel.SecretKey) (secretmodel.EncryptedSecretEnvelope, domaincore.StateVersion, bool, error) {
	var e secretmodel.EncryptedSecretEnvelope
	var ev, dk sql.NullInt64
	var cipher, purpose sql.NullString
	var nonce, ciphertext, hash []byte
	var version, deleted int64
	err := tx.QueryRowContext(ctx, "SELECT "+blobColumns+",state_version,deleted FROM main.encrypted_secret_blobs WHERE "+blobPredicate, blobKeyArgs(k)...).Scan(&ev, &cipher, &dk, &purpose, &nonce, &ciphertext, &hash, &version, &deleted)
	if err != nil {
		return e, 0, false, rowError(err)
	}
	if version <= 0 || (deleted != 0 && deleted != 1) {
		return e, 0, false, domaincore.ErrStorageFailure
	}
	if deleted == 1 {
		if ev.Valid || cipher.Valid || dk.Valid || purpose.Valid || nonce != nil || ciphertext != nil || hash != nil {
			return e, 0, false, domaincore.ErrStorageFailure
		}
		return e, domaincore.StateVersion(version), true, nil
	}
	if !ev.Valid || ev.Int64 != int64(secretmodel.EnvelopeV1) || !dk.Valid || dk.Int64 <= 0 || !cipher.Valid || !purpose.Valid || len(hash) != 32 {
		return e, 0, false, domaincore.ErrStorageFailure
	}
	e = secretmodel.EncryptedSecretEnvelope{EnvelopeVersion: secretmodel.EnvelopeVersion(ev.Int64), DataKeyVersion: secretmodel.DataKeyVersion(dk.Int64), CipherAlgorithm: secretmodel.CipherAlgorithm(cipher.String), Purpose: secretmodel.SecretPurpose(purpose.String), Nonce: nonce, Ciphertext: ciphertext}
	copy(e.AADHash[:], hash)
	if e.Validate() != nil || e.Purpose != k.Type.Purpose() {
		return secretmodel.EncryptedSecretEnvelope{}, 0, false, domaincore.ErrStorageFailure
	}
	return e.Clone(), domaincore.StateVersion(version), false, nil
}

func (r *secretBlobStore) Get(ctx context.Context, k secretmodel.SecretKey) (secretmodel.EncryptedSecretEnvelope, domaincore.StateVersion, error) {
	var e secretmodel.EncryptedSecretEnvelope
	var version domaincore.StateVersion
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := k.Validate(); err != nil {
			return err
		}
		if _, err := secretParent(ctx, tx, k.Scope); err != nil {
			return err
		}
		var deleted bool
		var err error
		e, version, deleted, err = readBlob(ctx, tx, k)
		if err == nil && deleted {
			return domaincore.ErrNotFound
		}
		return err
	})
	if err != nil {
		return secretmodel.EncryptedSecretEnvelope{}, 0, err
	}
	return e, version, nil
}

func (r *secretBlobStore) Put(ctx context.Context, k secretmodel.SecretKey, expected *domaincore.StateVersion, e secretmodel.EncryptedSecretEnvelope) (domaincore.StateVersion, error) {
	var version domaincore.StateVersion
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := k.Validate(); err != nil {
			return err
		}
		if expected != nil {
			if err := validExpectedVersion(*expected); err != nil {
				return err
			}
		}
		if err := e.Validate(); err != nil {
			return err
		}
		if e.Purpose != k.Type.Purpose() {
			return domaincore.ErrScopeMismatch
		}
		if _, err := secretParent(ctx, tx, k.Scope); err != nil {
			return err
		}
		_, current, deleted, err := readBlob(ctx, tx, k)
		exists := err == nil
		if err != nil && !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		version = 1
		if expected == nil {
			if exists && !deleted {
				return domaincore.ErrAlreadyExists
			}
			if exists {
				if err := validExpectedVersion(current); err != nil {
					return err
				}
				version = current + 1
			}
		} else {
			if !exists || deleted {
				return domaincore.ErrNotFound
			}
			if current != *expected {
				return domaincore.ErrVersionConflict
			}
			version = current + 1
		}
		e = e.Clone()
		values := []any{int64(e.EnvelopeVersion), e.CipherAlgorithm, int64(e.DataKeyVersion), e.Purpose, e.Nonce, e.Ciphertext, e.AADHash[:], int64(version)}
		var result sql.Result
		if !exists {
			args := append(blobKeyArgs(k), values...)
			result, err = tx.ExecContext(ctx, "INSERT INTO main.encrypted_secret_blobs ("+blobKeyColumns+","+blobColumns+",state_version,deleted) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)", args...)
			err = insertError(err)
		} else {
			args := append(values, blobKeyArgs(k)...)
			args = append(args, int64(current))
			result, err = tx.ExecContext(ctx, "UPDATE main.encrypted_secret_blobs SET "+blobAssignments+",state_version=?,deleted=0 WHERE "+blobPredicate+" AND state_version=?", args...)
		}
		if err != nil {
			return err
		}
		return exactlyOne(result)
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func (r *secretBlobStore) Delete(ctx context.Context, k secretmodel.SecretKey, expected domaincore.StateVersion) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := k.Validate(); err != nil {
			return err
		}
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if _, err := secretParent(ctx, tx, k.Scope); err != nil {
			return err
		}
		_, current, deleted, err := readBlob(ctx, tx, k)
		if err != nil {
			return err
		}
		if deleted {
			return domaincore.ErrNotFound
		}
		if current != expected {
			return domaincore.ErrVersionConflict
		}
		args := append([]any{int64(expected + 1)}, blobKeyArgs(k)...)
		args = append(args, int64(expected))
		result, err := tx.ExecContext(ctx, "UPDATE main.encrypted_secret_blobs SET deleted=1,state_version=?,envelope_version=NULL,cipher_algorithm=NULL,data_key_version=NULL,purpose=NULL,nonce=NULL,ciphertext=NULL,aad_hash=NULL WHERE "+blobPredicate+" AND state_version=? AND deleted=0", args...)
		if err != nil {
			return err
		}
		return exactlyOne(result)
	})
}
