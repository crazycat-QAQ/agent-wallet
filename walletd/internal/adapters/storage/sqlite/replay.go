//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type replayRepository struct{ scope *transactionScope }

var _ storageports.ReplayRepository = (*replayRepository)(nil)

const replayColumns = "instance_id,subject_wallet_id,principal_type,principal_id,credential_version,message_id,session_id,sequence,previous_command_hash,message_domain,wallet_id,caller_id,kind,idempotency_key,request_id,request_hash,signing_hash,proof_hash,operation_id,issued_at,expiry,created_at"

const replaySubjectWhere = "instance_id=? AND subject_wallet_id=? AND principal_type=? AND principal_id=? AND credential_version=?"

func replaySubjectArgs(s identitymodel.ReplaySubject) []any {
	return []any{s.InstanceID, s.WalletID, s.Kind, s.PrincipalID, int64(s.CredentialVersion)}
}

func scanReplay(row rowScanner) (identitymodel.ReplayRecord, error) {
	var r identitymodel.ReplayRecord
	var credential, sequence, issued, expiry int64
	var prev, request, signing, proof []byte
	var at string
	err := row.Scan(&r.Subject.InstanceID, &r.Subject.WalletID, &r.Subject.Kind, &r.Subject.PrincipalID, &credential, &r.Proof.MessageID, &r.Proof.SessionID, &sequence, &prev, &r.Domain, &r.Idempotency.Scope.WalletID, &r.Idempotency.CallerID, &r.Idempotency.Kind, &r.Idempotency.Key, &r.RequestID, &request, &signing, &proof, &r.OperationID, &issued, &expiry, &at)
	if err != nil {
		return identitymodel.ReplayRecord{}, rowError(err)
	}
	if credential <= 0 || sequence <= 0 || issued <= 0 || expiry <= 0 {
		return identitymodel.ReplayRecord{}, domaincore.ErrStorageFailure
	}
	r.Subject.CredentialVersion = identitymodel.CredentialVersion(credential)
	r.Proof.Sequence = uint64(sequence)
	r.Idempotency.Scope.InstanceID = r.Subject.InstanceID
	r.IssuedAt, r.Expiry = identitymodel.MessageTime(issued), identitymodel.MessageTime(expiry)
	for _, pair := range []struct {
		raw []byte
		dst *identitymodel.MessageDigest
	}{{prev, &r.Proof.PreviousCommandHash}, {request, &r.RequestHash}, {signing, &r.SigningHash}, {proof, &r.ProofHash}} {
		if len(pair.raw) != 32 {
			return identitymodel.ReplayRecord{}, domaincore.ErrStorageFailure
		}
		copy(pair.dst[:], pair.raw)
	}
	r.CreatedAt, err = storedTime(at)
	if err != nil || r.Validate() != nil {
		return identitymodel.ReplayRecord{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func readReplay(ctx context.Context, tx *sql.Tx, ref identitymodel.ReplayRef) (identitymodel.ReplayRecord, error) {
	r, err := scanReplay(tx.QueryRowContext(ctx, "SELECT "+replayColumns+" FROM main.replay_records WHERE "+replaySubjectWhere+" AND message_id=?", append(replaySubjectArgs(ref.Subject), ref.MessageID)...))
	if err != nil {
		return identitymodel.ReplayRecord{}, err
	}
	if r.Ref() != ref {
		return identitymodel.ReplayRecord{}, domaincore.ErrStorageFailure
	}
	return r, nil
}

func (r *replayRepository) Get(ctx context.Context, ref identitymodel.ReplayRef) (result identitymodel.ReplayRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		if e := requireOperationScope(ctx, tx, domaincore.OperationScope{InstanceID: ref.Subject.InstanceID, WalletID: ref.Subject.WalletID}); e != nil {
			return e
		}
		var e error
		result, e = readReplay(ctx, tx, ref)
		return e
	})
	if err != nil {
		return identitymodel.ReplayRecord{}, err
	}
	return result, nil
}

func readOwnerHead(ctx context.Context, tx *sql.Tx, id domaincore.InstanceID) (identitymodel.CommandChainHead, error) {
	var h identitymodel.CommandChainHead
	var credential, sequence, version int64
	var hash []byte
	var created, updated string
	err := tx.QueryRowContext(ctx, "SELECT instance_id,credential_version,command_sequence,command_hash,state_version,created_at,updated_at FROM main.command_chain_heads WHERE instance_id=?", id).Scan(&h.InstanceID, &credential, &sequence, &hash, &version, &created, &updated)
	if err != nil {
		return identitymodel.CommandChainHead{}, rowError(err)
	}
	if credential <= 0 || sequence <= 0 || len(hash) != 32 {
		return identitymodel.CommandChainHead{}, domaincore.ErrStorageFailure
	}
	h.CredentialVersion, h.Sequence = identitymodel.CredentialVersion(credential), uint64(sequence)
	copy(h.CommandHash[:], hash)
	h.RecordVersion, err = storedVersion(version, created, updated)
	if err != nil || h.Validate() != nil || h.InstanceID != id {
		return identitymodel.CommandChainHead{}, domaincore.ErrStorageFailure
	}
	if h.Sequence == 1 {
		var genesis []byte
		if err = tx.QueryRowContext(ctx, "SELECT owner_command_hash FROM main.instance_initial_identities WHERE instance_id=?", id).Scan(&genesis); err != nil {
			return identitymodel.CommandChainHead{}, err
		}
		if h.CredentialVersion != 1 || len(genesis) != 32 || identitymodel.MessageDigest(genesis) != h.CommandHash {
			return identitymodel.CommandChainHead{}, domaincore.ErrStorageFailure
		}
	} else {
		subject := identitymodel.ReplaySubject{InstanceID: id, Kind: identitymodel.PrincipalOwner, PrincipalID: string(id), CredentialVersion: h.CredentialVersion}
		r, e := scanReplay(tx.QueryRowContext(ctx, "SELECT "+replayColumns+" FROM main.replay_records WHERE "+replaySubjectWhere+" AND session_id='' AND sequence=?", append(replaySubjectArgs(subject), sequence)...))
		if e != nil || r.Subject != subject || r.Proof.Sequence != h.Sequence || r.SigningHash != h.CommandHash {
			return identitymodel.CommandChainHead{}, domaincore.ErrStorageFailure
		}
	}
	return h, nil
}

func (r *replayRepository) GetOwnerHead(ctx context.Context, id domaincore.InstanceID) (result identitymodel.CommandChainHead, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, id); e != nil {
			return e
		}
		var e error
		result, e = readOwnerHead(ctx, tx, id)
		return e
	})
	if err != nil {
		return identitymodel.CommandChainHead{}, err
	}
	return result, nil
}

func (r *replayRepository) InitializeOwnerChain(ctx context.Context, id domaincore.InstanceID) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		p, err := requireInstance(ctx, tx, id)
		if err != nil {
			return err
		}
		// This cannot be used to reset the chain of an initialized instance.
		if p.State != domaincore.InstanceUninitialized || p.OwnerPublicKeyVersion != 0 {
			return domaincore.ErrInvalidTransition
		}
		var hash []byte
		var at string
		var opID domaincore.OperationID
		if err = tx.QueryRowContext(ctx, "SELECT operation_id,owner_command_hash,created_at FROM main.instance_initial_identities WHERE instance_id=?", id).Scan(&opID, &hash, &at); err != nil {
			return rowError(err)
		}
		b, err := readInitBinding(ctx, tx, p)
		if err != nil {
			return err
		}
		op, err := readOperation(ctx, tx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: id}, OperationID: opID})
		if err != nil {
			return err
		}
		if b.Intent.OperationID != opID || op.Kind != domaincore.OperationInstanceInit || op.State != domaincore.OperationRunning || len(hash) != 32 {
			return domaincore.ErrInvalidTransition
		}
		created, err := storedTime(at)
		if err != nil {
			return err
		}
		h := identitymodel.CommandChainHead{InstanceID: id, CredentialVersion: 1, Sequence: 1, CommandHash: identitymodel.MessageDigest(hash), RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: created, UpdatedAt: created}}
		if h.Validate() != nil {
			return domaincore.ErrStorageFailure
		}
		inserted, err := tx.ExecContext(ctx, "INSERT INTO main.command_chain_heads(instance_id,credential_version,command_sequence,command_hash,state_version,created_at,updated_at) VALUES(?,1,1,?,1,?,?)", id, hash, at, at)
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(inserted)
	})
}

func (r *replayRepository) Consume(ctx context.Context, record identitymodel.ReplayRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := record.Validate(); e != nil {
			return e
		}
		if e := requireOperationScope(ctx, tx, record.Idempotency.Scope); e != nil {
			return e
		}
		// Duplicate IDs are rejected independently of the session/counter.
		_, e := readReplay(ctx, tx, record.Ref())
		if e == nil {
			return domaincore.ErrReplayDetected
		}
		if e != domaincore.ErrNotFound {
			return e
		}
		var head identitymodel.CommandChainHead
		if record.Subject.Kind == identitymodel.PrincipalOwner {
			head, e = readOwnerHead(ctx, tx, record.Subject.InstanceID)
			if e != nil {
				return e
			}
			if e = ownerHeadAcceptsCredential(ctx, tx, head, record.Subject.CredentialVersion); e != nil {
				return e
			}
			if head.Sequence >= domaincore.MaxVersion || uint64(head.Version) >= domaincore.MaxVersion || record.Proof.Sequence != head.Sequence+1 || record.Proof.PreviousCommandHash != head.CommandHash {
				return domaincore.ErrReplayDetected
			}
			if record.CreatedAt.Before(head.UpdatedAt) {
				return domaincore.ErrInvalidArgument
			}
		} else {
			last, e := scanReplay(tx.QueryRowContext(ctx, "SELECT "+replayColumns+" FROM main.replay_records WHERE "+replaySubjectWhere+" AND session_id=? ORDER BY sequence DESC LIMIT 1", append(replaySubjectArgs(record.Subject), record.Proof.SessionID)...))
			if e != nil && e != domaincore.ErrNotFound {
				return e
			}
			var previous uint64
			if e == nil {
				if last.Subject != record.Subject || last.Proof.SessionID != record.Proof.SessionID {
					return domaincore.ErrStorageFailure
				}
				previous = last.Proof.Sequence
			}
			if previous >= domaincore.MaxVersion || record.Proof.Sequence != previous+1 {
				return domaincore.ErrReplayDetected
			}
		}
		s := record.Subject
		p := record.Proof
		i := record.Idempotency
		args := append(replaySubjectArgs(s), p.MessageID, p.SessionID, int64(p.Sequence), p.PreviousCommandHash[:], record.Domain, i.Scope.WalletID, i.CallerID, i.Kind, i.Key, record.RequestID, record.RequestHash[:], record.SigningHash[:], record.ProofHash[:], record.OperationID, int64(record.IssuedAt), int64(record.Expiry), record.CreatedAt.UTC().Format(businessTimeLayout))
		inserted, e := tx.ExecContext(ctx, "INSERT INTO main.replay_records("+replayColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		if e != nil {
			return e
		}
		if e = exactlyOne(inserted); e != nil {
			return e
		}
		if s.Kind == identitymodel.PrincipalOwner {
			updated, e := tx.ExecContext(ctx, "UPDATE main.command_chain_heads SET command_sequence=?,command_hash=?,state_version=?,updated_at=?,credential_version=? WHERE instance_id=? AND credential_version=? AND command_sequence=? AND command_hash=? AND state_version=?", int64(p.Sequence), record.SigningHash[:], int64(head.Version+1), record.CreatedAt.UTC().Format(businessTimeLayout), int64(s.CredentialVersion), s.InstanceID, int64(head.CredentialVersion), int64(head.Sequence), head.CommandHash[:], int64(head.Version))
			if e != nil {
				return e
			}
			return exactlyOne(updated)
		}
		return nil
	})
}
