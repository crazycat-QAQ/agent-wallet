//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type credentialRotationRepository struct{ scope *transactionScope }

var _ storageports.CredentialRotationRepository = (*credentialRotationRepository)(nil)

const rotationColumns = "instance_id,wallet_id,kind,subject_id,credential_version,previous_version,operation_id,owner_credential_version,command_sequence,command_hash,body_hash,key_id,record_json,created_at"

func scanRotation(row rowScanner) (identitymodel.CredentialRotationRecord, error) {
	var v identitymodel.CredentialRotationRecord
	var subject identitymodel.ReplaySubject
	var previous, credential, owner, seq int64
	var op domaincore.OperationID
	var command, body, key []byte
	var raw, created string
	if e := row.Scan(&subject.InstanceID, &subject.WalletID, &subject.Kind, &subject.PrincipalID, &credential, &previous, &op, &owner, &seq, &command, &body, &key, &raw, &created); e != nil {
		return v, rowError(e)
	}
	if credential < 2 || previous != credential-1 || owner <= 0 || seq < 2 || len(command) != 32 || len(body) != 32 || len(key) != 32 || len(raw) > 65536 {
		return v, domaincore.ErrStorageFailure
	}
	subject.CredentialVersion = identitymodel.CredentialVersion(credential)
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&v) != nil || v.Validate() != nil {
		return identitymodel.CredentialRotationRecord{}, domaincore.ErrStorageFailure
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(canonical, []byte(raw)) {
		return identitymodel.CredentialRotationRecord{}, domaincore.ErrStorageFailure
	}
	at, e := storedTime(created)
	if e != nil || v.Subject != subject || v.Ref != (identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: subject.InstanceID, WalletID: subject.WalletID}, OperationID: op}) || v.PreviousVersion() != identitymodel.CredentialVersion(previous) || v.Authorization.Message.Header.CredentialVersion != domaincore.StateVersion(owner) || v.Authorization.Message.CommandSequence != uint64(seq) || v.CommandHash != identitymodel.MessageDigest(command) || v.Authorization.Message.Header.BodyHash != identitymodel.MessageDigest(body) || v.KeyID != identitymodel.SigningKeyID(key) || !v.CreatedAt.Equal(at) {
		return identitymodel.CredentialRotationRecord{}, domaincore.ErrStorageFailure
	}
	return v.Clone(), nil
}

func readRotationByCredential(ctx context.Context, tx *sql.Tx, subject identitymodel.ReplaySubject) (identitymodel.CredentialRotationRecord, error) {
	v, e := scanRotation(tx.QueryRowContext(ctx, "SELECT "+rotationColumns+" FROM main.credential_rotation_records WHERE instance_id=? AND wallet_id=? AND kind=? AND subject_id=? AND credential_version=?", subject.InstanceID, subject.WalletID, subject.Kind, subject.PrincipalID, int64(subject.CredentialVersion)))
	if e == nil && v.Subject != subject {
		return identitymodel.CredentialRotationRecord{}, domaincore.ErrStorageFailure
	}
	return v, e
}

func (r *credentialRotationRepository) GetByCredential(ctx context.Context, subject identitymodel.ReplaySubject) (result identitymodel.CredentialRotationRecord, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if subject.Validate() != nil || subject.CredentialVersion < 2 {
			return domaincore.ErrInvalidArgument
		}
		if e := requireOperationScope(ctx, tx, domaincore.OperationScope{InstanceID: subject.InstanceID, WalletID: subject.WalletID}); e != nil {
			return e
		}
		var e error
		result, e = readRotationByCredential(ctx, tx, subject)
		return e
	})
	if err != nil {
		return identitymodel.CredentialRotationRecord{}, err
	}
	return result, nil
}

func (r *credentialRotationRepository) Get(ctx context.Context, ref identitymodel.CredentialRotationRef) (result identitymodel.CredentialRotationRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return domaincore.ErrInvalidArgument
		}
		if e := requireOperationScope(ctx, tx, ref.Scope); e != nil {
			return e
		}
		var e error
		result, e = scanRotation(tx.QueryRowContext(ctx, "SELECT "+rotationColumns+" FROM main.credential_rotation_records WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID))
		if e == nil && result.Ref != ref {
			return domaincore.ErrStorageFailure
		}
		return e
	})
	if err != nil {
		return identitymodel.CredentialRotationRecord{}, err
	}
	return result, nil
}

func (r *credentialRotationRepository) Create(ctx context.Context, v identitymodel.CredentialRotationRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := v.Validate(); e != nil {
			return e
		}
		if e := requireOperationScope(ctx, tx, v.Ref.Scope); e != nil {
			return e
		}
		raw, e := json.Marshal(v)
		if e != nil || len(raw) > 65536 {
			return domaincore.ErrInvalidArgument
		}
		m := v.Authorization.Message
		inserted, e := tx.ExecContext(ctx, "INSERT INTO main.credential_rotation_records("+rotationColumns+",operation_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", v.Subject.InstanceID, v.Subject.WalletID, v.Subject.Kind, v.Subject.PrincipalID, int64(v.Subject.CredentialVersion), int64(v.PreviousVersion()), v.Ref.OperationID, int64(m.Header.CredentialVersion), int64(m.CommandSequence), v.CommandHash[:], m.Header.BodyHash[:], v.KeyID[:], string(raw), v.CreatedAt.UTC().Format(businessTimeLayout), domaincore.OperationAuthenticatedRequest)
		if e != nil {
			return insertError(e)
		}
		return exactlyOne(inserted)
	})
}

// A chain head records its LAST SIGNER generation. A normal Owner transition
// keeps that head/hash/sequence and permits only the immediately authorized next
// generation. The next command then stores its own signer generation in the head.
func ownerHeadAcceptsCredential(ctx context.Context, tx *sql.Tx, h identitymodel.CommandChainHead, next identitymodel.CredentialVersion) error {
	if h.CredentialVersion == next {
		return nil
	}
	if uint64(h.CredentialVersion) >= domaincore.MaxVersion || next != h.CredentialVersion+1 {
		return domaincore.ErrReplayDetected
	}
	r, e := readRotationByCredential(ctx, tx, identitymodel.ReplaySubject{InstanceID: h.InstanceID, Kind: identitymodel.PrincipalOwner, PrincipalID: string(h.InstanceID), CredentialVersion: next})
	if e != nil {
		return e
	}
	if r.Subject.Kind != identitymodel.PrincipalOwner || r.PreviousVersion() != h.CredentialVersion || r.CommandHash != h.CommandHash || r.Authorization.Message.CommandSequence != h.Sequence {
		return domaincore.ErrStorageFailure
	}
	current, e := getOwner(ctx, tx, identitymodel.OwnerCredentialRef{InstanceID: h.InstanceID, CredentialVersion: next})
	if e != nil {
		return e
	}
	parent, e := requireInstance(ctx, tx, h.InstanceID)
	if e != nil {
		return e
	}
	if current.Status != identitymodel.CredentialActive || current.Key.PublicKey != r.PublicKey || current.Key.KeyID != r.KeyID || parent.OwnerPublicKeyVersion != uint64(next) {
		return domaincore.ErrInvalidTransition
	}
	return nil
}
