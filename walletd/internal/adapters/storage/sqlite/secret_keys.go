//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

const wrappedColumns = "data_key_version,envelope_version,protector_id,protector_key_id,wrap_algorithm,kdf,kdf_parameters,salt,nonce,ciphertext,context_hash,state_version"

const wrappedAssignments = "data_key_version=?,envelope_version=?,protector_id=?,protector_key_id=?,wrap_algorithm=?,kdf=?,kdf_parameters=?,salt=?,nonce=?,ciphertext=?,context_hash=?,state_version=?"

// Identifiers here are fixed source constants, never supplied by callers.
type keyEnvelopeLocation struct {
	table, columns, predicate, marks string
	args                             []any
	scope                            secretmodel.SecretScope
}

func instanceKeyLocation(id domaincore.InstanceID) keyEnvelopeLocation {
	return keyEnvelopeLocation{"main.instance_key_envelopes", "instance_id", "instance_id=?", "?", []any{id}, secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: id}}
}

func walletKeyLocation(ref domaincore.WalletRef) keyEnvelopeLocation {
	return keyEnvelopeLocation{"main.wallet_key_envelopes", "instance_id,wallet_id", "instance_id=? AND wallet_id=?", "?,?", []any{ref.InstanceID, ref.WalletID}, secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}}
}

func secretParent(ctx context.Context, tx *sql.Tx, scope secretmodel.SecretScope) (storagemodel.InstanceMetadata, error) {
	if err := scope.Validate(); err != nil {
		return storagemodel.InstanceMetadata{}, err
	}
	parent, err := requireInstance(ctx, tx, scope.InstanceID)
	if err != nil {
		return storagemodel.InstanceMetadata{}, err
	}
	if scope.Kind == secretmodel.ScopeWallet {
		if _, err = readWallet(ctx, tx, domaincore.WalletRef{InstanceID: scope.InstanceID, WalletID: scope.WalletID}, parent); err != nil {
			return storagemodel.InstanceMetadata{}, err
		}
	}
	return parent, nil
}

// This is a binding sanity check, not proof of AEAD authenticity.
func validateWrappedBinding(w secretmodel.WrappedKeyMaterial, version secretmodel.DataKeyVersion, scope secretmodel.SecretScope, parent storagemodel.InstanceMetadata) error {
	if !version.Valid() {
		return domaincore.ErrInvalidEnvelope
	}
	if err := w.Validate(); err != nil {
		return err
	}
	c := secretmodel.KeyWrapContext{Scope: scope, Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: version, ProtectorID: w.ProtectorID}
	var encoded secretmodel.EncodedKeyWrapContext
	var err error
	if scope.Kind == secretmodel.ScopeInstance {
		encoded, err = secretmodel.BuildInstanceKeyWrapContext(c)
	} else {
		encoded, err = secretmodel.BuildWalletKeyWrapContext(c)
	}
	if err != nil {
		return err
	}
	hash, err := encoded.Hash()
	if err != nil {
		return err
	}
	if hash != w.ContextHash {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

func readWrapped(ctx context.Context, tx *sql.Tx, loc keyEnvelopeLocation, parent storagemodel.InstanceMetadata) (secretmodel.WrappedKeyMaterial, secretmodel.DataKeyVersion, domaincore.StateVersion, error) {
	var w secretmodel.WrappedKeyMaterial
	var dk, ev, cas int64
	var hash []byte
	err := tx.QueryRowContext(ctx, "SELECT "+wrappedColumns+" FROM "+loc.table+" WHERE "+loc.predicate, loc.args...).Scan(&dk, &ev, &w.ProtectorID, &w.ProtectorKeyID, &w.WrapAlgorithm, &w.KDF, &w.KDFParameters, &w.Salt, &w.Nonce, &w.Ciphertext, &hash, &cas)
	if err != nil {
		return secretmodel.WrappedKeyMaterial{}, 0, 0, rowError(err)
	}
	if dk <= 0 || ev != int64(secretmodel.EnvelopeV1) || cas <= 0 || len(hash) != 32 {
		return secretmodel.WrappedKeyMaterial{}, 0, 0, domaincore.ErrStorageFailure
	}
	w.EnvelopeVersion = secretmodel.EnvelopeVersion(ev)
	copy(w.ContextHash[:], hash)
	if validateWrappedBinding(w, secretmodel.DataKeyVersion(dk), loc.scope, parent) != nil {
		return secretmodel.WrappedKeyMaterial{}, 0, 0, domaincore.ErrStorageFailure
	}
	return w.Clone(), secretmodel.DataKeyVersion(dk), domaincore.StateVersion(cas), nil
}

func putWrapped(ctx context.Context, tx *sql.Tx, loc keyEnvelopeLocation, expected *domaincore.StateVersion, dk secretmodel.DataKeyVersion, w secretmodel.WrappedKeyMaterial) (domaincore.StateVersion, error) {
	if expected != nil {
		if err := validExpectedVersion(*expected); err != nil {
			return 0, err
		}
	}
	parent, err := secretParent(ctx, tx, loc.scope)
	if err != nil {
		return 0, err
	}
	if err = validateWrappedBinding(w, dk, loc.scope, parent); err != nil {
		return 0, err
	}
	_, _, current, err := readWrapped(ctx, tx, loc, parent)
	next := domaincore.StateVersion(1)
	if expected == nil {
		if err == nil {
			return 0, domaincore.ErrAlreadyExists
		}
		if !errors.Is(err, domaincore.ErrNotFound) {
			return 0, err
		}
	} else {
		if err != nil {
			return 0, err
		}
		if current != *expected {
			return 0, domaincore.ErrVersionConflict
		}
		next = *expected + 1
	}
	w = w.Clone()
	values := []any{int64(dk), int64(w.EnvelopeVersion), w.ProtectorID, w.ProtectorKeyID, w.WrapAlgorithm, w.KDF, w.KDFParameters, w.Salt, w.Nonce, w.Ciphertext, w.ContextHash[:], int64(next)}
	var result sql.Result
	if expected == nil {
		args := append(append([]any{}, loc.args...), values...)
		result, err = tx.ExecContext(ctx, "INSERT INTO "+loc.table+" ("+loc.columns+","+wrappedColumns+") VALUES ("+loc.marks+",?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		err = insertError(err)
	} else {
		args := append(values, loc.args...)
		args = append(args, int64(*expected))
		result, err = tx.ExecContext(ctx, "UPDATE "+loc.table+" SET "+wrappedAssignments+" WHERE "+loc.predicate+" AND state_version=?", args...)
	}
	if err != nil {
		return 0, err
	}
	if err = exactlyOne(result); err != nil {
		return 0, err
	}
	return next, nil
}

func (r *instanceKeyEnvelopeStore) Put(ctx context.Context, id domaincore.InstanceID, expected *domaincore.StateVersion, e secretmodel.InstanceKeyEnvelope) (domaincore.StateVersion, error) {
	var version domaincore.StateVersion
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		if e.InstanceID != id {
			return domaincore.ErrScopeMismatch
		}
		var err error
		version, err = putWrapped(ctx, tx, instanceKeyLocation(id), expected, e.DataKeyVersion, e.WrappedIDK)
		return err
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func (r *instanceKeyEnvelopeStore) Get(ctx context.Context, id domaincore.InstanceID) (secretmodel.InstanceKeyEnvelope, domaincore.StateVersion, error) {
	var e secretmodel.InstanceKeyEnvelope
	var version domaincore.StateVersion
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		loc := instanceKeyLocation(id)
		parent, err := secretParent(ctx, tx, loc.scope)
		if err != nil {
			return err
		}
		e.WrappedIDK, e.DataKeyVersion, version, err = readWrapped(ctx, tx, loc, parent)
		e.InstanceID = id
		return err
	})
	if err != nil {
		return secretmodel.InstanceKeyEnvelope{}, 0, err
	}
	return e, version, nil
}

func (r *walletKeyEnvelopeStore) Put(ctx context.Context, ref domaincore.WalletRef, expected *domaincore.StateVersion, e secretmodel.WalletKeyEnvelope) (domaincore.StateVersion, error) {
	var version domaincore.StateVersion
	err := r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ref.Validate(); err != nil {
			return err
		}
		if e.Ref != ref {
			return domaincore.ErrScopeMismatch
		}
		var err error
		version, err = putWrapped(ctx, tx, walletKeyLocation(ref), expected, e.DataKeyVersion, e.WrappedWDK)
		return err
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func (r *walletKeyEnvelopeStore) Get(ctx context.Context, ref domaincore.WalletRef) (secretmodel.WalletKeyEnvelope, domaincore.StateVersion, error) {
	var e secretmodel.WalletKeyEnvelope
	var version domaincore.StateVersion
	err := r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		loc := walletKeyLocation(ref)
		parent, err := secretParent(ctx, tx, loc.scope)
		if err != nil {
			return err
		}
		e.WrappedWDK, e.DataKeyVersion, version, err = readWrapped(ctx, tx, loc, parent)
		e.Ref = ref
		return err
	})
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, 0, err
	}
	return e, version, nil
}
