//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
)

type journalRepository struct{ scope *transactionScope }

func readJournal(ctx context.Context, tx *sql.Tx, c audit.Chain, id string) (out journal.SignedRecord, err error) {
	if _, e := auditAuthority(ctx, tx, c); e != nil {
		return out, e
	}
	return readLinkedJournal(ctx, tx, c, id, nil)
}

// verified, when supplied, must be the result of readAudit in this transaction
// immediately before this call. The Device signature and full link to that
// exact signed event are always verified here.
func readLinkedJournal(ctx context.Context, tx *sql.Tx, c audit.Chain, id string, verified *audit.SignedEvent) (out journal.SignedRecord, err error) {
	var wallet, actor string
	var sequence int64
	var hash, raw []byte
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,actor,sequence,record_hash,encoded FROM main.signed_critical_records WHERE instance_id=? AND event_id=?", c.Wallet.InstanceID, id).Scan(&wallet, &actor, &sequence, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	if wallet != string(c.Wallet.WalletID) || actor != string(c.Actor) {
		return out, core.ErrScopeMismatch
	}
	codec, e := canonical.NewCriticalCodec()
	if e != nil {
		return out, e
	}
	out, e = codec.DecodeSignedCritical(raw)
	if e != nil || out.Record.Chain != c || out.Record.EventID != id || sequence != int64(out.Record.Sequence) || len(hash) != 32 {
		return journal.SignedRecord{}, core.ErrStorageFailure
	}
	h, e := codec.HashSignedCritical(out)
	if e != nil || !bytes.Equal(h[:], hash) {
		return journal.SignedRecord{}, core.ErrStorageFailure
	}
	key, e := criticalAuthority(ctx, tx, c, out.Record.DeviceID, out.Record.KeyVersion, false)
	if e != nil {
		return journal.SignedRecord{}, e
	}
	if verified == nil {
		linked, e := readAudit(ctx, tx, c, id)
		if e != nil {
			return journal.SignedRecord{}, e
		}
		verified = &linked
	} else if verified.Event.Chain != c || verified.Event.EventID != id {
		return journal.SignedRecord{}, core.ErrStorageFailure
	}
	ac, _ := canonical.NewAuditCodec()
	ah, e := ac.HashSignedAudit(*verified)
	if e != nil || ah != out.Record.AuditHash || verified.Event.Fact != out.Record.Fact || out.Record.CreatedAt.Before(verified.Event.CreatedAt) {
		return journal.SignedRecord{}, core.ErrStorageFailure
	}
	sig, e := crypt.NewCriticalSignatures(codec)
	if e != nil || sig.VerifyCritical(ctx, key, out) != nil {
		return journal.SignedRecord{}, core.ErrStorageFailure
	}
	return out, nil
}
func readJournalHead(ctx context.Context, tx *sql.Tx, c audit.Chain) (h journal.Head, err error) {
	h.Chain = c
	if _, e := auditAuthority(ctx, tx, c); e != nil {
		return journal.Head{}, e
	}
	var seq, count, max int64
	var hash []byte
	err = tx.QueryRowContext(ctx, "SELECT sequence,record_hash FROM main.critical_journal_heads WHERE instance_id=? AND wallet_id=? AND actor=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor).Scan(&seq, &hash)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return journal.Head{}, err
	}
	if e := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(sequence),0) FROM main.signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor).Scan(&count, &max); e != nil {
		return journal.Head{}, e
	}
	if missing {
		if count != 0 {
			return journal.Head{}, core.ErrStorageFailure
		}
		return h, nil
	}
	if seq < 1 || count != seq || max != seq || len(hash) != 32 {
		return journal.Head{}, core.ErrStorageFailure
	}
	h.Sequence = core.StateVersion(seq)
	copy(h.Hash[:], hash)
	var id string
	if e := tx.QueryRowContext(ctx, "SELECT event_id FROM main.signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, seq).Scan(&id); e != nil {
		return journal.Head{}, core.ErrStorageFailure
	}
	last, e := readJournal(ctx, tx, c, id)
	if e != nil {
		return journal.Head{}, e
	}
	codec, _ := canonical.NewCriticalCodec()
	digest, e := codec.HashSignedCritical(last)
	if e != nil || digest != h.Hash {
		return journal.Head{}, core.ErrStorageFailure
	}
	if seq > 1 {
		var previous []byte
		if e := tx.QueryRowContext(ctx, "SELECT record_hash FROM main.signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, seq-1).Scan(&previous); e != nil || len(previous) != 32 || !bytes.Equal(previous, last.Record.PreviousHash[:]) {
			return journal.Head{}, core.ErrStorageFailure
		}
	}
	return h, nil
}
func (r *journalRepository) Head(ctx context.Context, c audit.Chain) (out journal.Head, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readJournalHead(ctx, tx, c)
		return e
	})
	if err != nil {
		return journal.Head{}, err
	}
	return
}
func (r *journalRepository) Get(ctx context.Context, c audit.Chain, id string) (out journal.SignedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !core.ValidToken(id, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
		var e error
		out, e = readJournal(ctx, tx, c, id)
		return e
	})
	if err != nil {
		return journal.SignedRecord{}, err
	}
	return
}
func (r *journalRepository) ListAfter(ctx context.Context, c audit.Chain, after uint64, limit int) (out []journal.SignedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if after > core.MaxVersion || limit < 1 || limit > 100 {
			return core.ErrInvalidArgument
		}
		if _, e := readJournalHead(ctx, tx, c); e != nil {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT event_id FROM main.signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence>? ORDER BY sequence LIMIT ?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(after), limit)
		if e != nil {
			return e
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return e
			}
			ids = append(ids, id)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for _, id := range ids {
			v, e := readJournal(ctx, tx, c, id)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return
}
func (r *journalRepository) Append(ctx context.Context, expected journal.Head, v journal.SignedRecord) (out journal.Head, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if expected.Validate() != nil || v.Validate() != nil || expected.Chain != v.Record.Chain {
			return core.ErrInvalidArgument
		}
		codec, e := canonical.NewCriticalCodec()
		if e != nil {
			return e
		}
		raw, e := codec.EncodeSignedCritical(v)
		if e != nil {
			return e
		}
		previous, e := readJournal(ctx, tx, v.Record.Chain, v.Record.EventID)
		if e == nil {
			old, _ := codec.EncodeSignedCritical(previous)
			if !bytes.Equal(old, raw) {
				return core.ErrIdempotencyConflict
			}
			h, e := codec.HashSignedCritical(previous)
			out = journal.Head{Chain: v.Record.Chain, Sequence: v.Record.Sequence, Hash: h}
			return e
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		current, e := readJournalHead(ctx, tx, expected.Chain)
		if e != nil {
			return e
		}
		if current != expected || uint64(current.Sequence) >= core.MaxVersion || v.Record.Sequence != current.Sequence+1 || v.Record.PreviousHash != current.Hash {
			return core.ErrVersionConflict
		}
		key, e := criticalAuthority(ctx, tx, expected.Chain, v.Record.DeviceID, v.Record.KeyVersion, true)
		if e != nil {
			return e
		}
		sig, e := crypt.NewCriticalSignatures(codec)
		if e != nil {
			return e
		}
		if e = sig.VerifyCritical(ctx, key, v); e != nil {
			return e
		}
		if current.Sequence > 0 {
			var created string
			if e = tx.QueryRowContext(ctx, "SELECT encoded FROM main.signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", expected.Chain.Wallet.InstanceID, expected.Chain.Wallet.WalletID, expected.Chain.Actor, int64(current.Sequence)).Scan(&created); e != nil {
				return e
			}
			last, e := codec.DecodeSignedCritical([]byte(created))
			if e != nil || v.Record.CreatedAt.Before(last.Record.CreatedAt) {
				return core.ErrInvalidArgument
			}
		}
		linked, e := readAudit(ctx, tx, v.Record.Chain, v.Record.EventID)
		if e != nil {
			return e
		}
		ac, _ := canonical.NewAuditCodec()
		ah, e := ac.HashSignedAudit(linked)
		if e != nil || ah != v.Record.AuditHash || linked.Event.Fact != v.Record.Fact || v.Record.CreatedAt.Before(linked.Event.CreatedAt) {
			return core.ErrScopeMismatch
		}
		hash, e := codec.HashSignedCritical(v)
		if e != nil {
			return e
		}
		c := expected.Chain
		if current.Sequence == 0 {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.critical_journal_heads(instance_id,wallet_id,actor,sequence,record_hash) VALUES(?,?,?,?,?)", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(v.Record.Sequence), hash[:])
		} else {
			var result sql.Result
			result, e = tx.ExecContext(ctx, "UPDATE main.critical_journal_heads SET sequence=?,record_hash=? WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=? AND record_hash=?", int64(v.Record.Sequence), hash[:], c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(current.Sequence), current.Hash[:])
			if e == nil {
				e = exactlyOne(result)
			}
		}
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.signed_critical_records(instance_id,event_id,wallet_id,actor,sequence,record_hash,encoded) VALUES(?,?,?,?,?,?,?)", c.Wallet.InstanceID, v.Record.EventID, c.Wallet.WalletID, c.Actor, int64(v.Record.Sequence), hash[:], raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		out = journal.Head{Chain: c, Sequence: v.Record.Sequence, Hash: hash}
		return nil
	})
	if err != nil {
		return journal.Head{}, err
	}
	return
}

func criticalAuthority(ctx context.Context, tx *sql.Tx, c audit.Chain, deviceID string, version core.StateVersion, active bool) (identity.IdentityPublicKey, error) {
	if _, e := auditAuthority(ctx, tx, c); e != nil {
		return identity.IdentityPublicKey{}, e
	}
	var anchor []byte
	if e := tx.QueryRowContext(ctx, "SELECT device_key_id FROM main.instance_initial_identities WHERE instance_id=?", c.Wallet.InstanceID).Scan(&anchor); e != nil {
		return identity.IdentityPublicKey{}, e
	}
	if len(anchor) != 32 || deviceID != hex.EncodeToString(anchor) {
		return identity.IdentityPublicKey{}, core.ErrScopeMismatch
	}
	credential, e := getDevice(ctx, tx, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: c.Wallet.InstanceID, DeviceID: deviceID}, CredentialVersion: identity.CredentialVersion(version)})
	if e != nil {
		return identity.IdentityPublicKey{}, e
	}
	if credential.SubjectInstanceID != c.Wallet.InstanceID || credential.NodeRole != c.Actor || active && credential.Status != identity.CredentialActive {
		return identity.IdentityPublicKey{}, core.ErrIdentityKeyMismatch
	}
	return credential.Key.PublicKey, nil
}
