//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type auditRepository struct{ scope *transactionScope }

func auditAuthority(ctx context.Context, tx *sql.Tx, c audit.Chain) (identity.IdentityPublicKey, error) {
	if c.Validate() != nil {
		return identity.IdentityPublicKey{}, core.ErrInvalidArgument
	}
	p, e := requireInstance(ctx, tx, c.Wallet.InstanceID)
	if e != nil {
		return identity.IdentityPublicKey{}, e
	}
	if p.Environment != c.Environment || p.NodeRole != c.Actor || p.State != core.InstanceInitialized {
		return identity.IdentityPublicKey{}, core.ErrScopeMismatch
	}
	if _, e = readWallet(ctx, tx, c.Wallet, p); e != nil {
		return identity.IdentityPublicKey{}, e
	}
	var pub, id []byte
	e = tx.QueryRowContext(ctx, "SELECT audit_public_key,audit_key_id FROM main.instance_initial_identities WHERE instance_id=?", c.Wallet.InstanceID).Scan(&pub, &id)
	if e != nil {
		return identity.IdentityPublicKey{}, rowError(e)
	}
	if len(pub) != 32 || len(id) != 32 {
		return identity.IdentityPublicKey{}, core.ErrStorageFailure
	}
	key := identity.IdentityPublicKey(pub)
	if identity.IdentityKeyID(key) != identity.SigningKeyID(id) {
		return identity.IdentityPublicKey{}, core.ErrStorageFailure
	}
	return key, nil
}
func readAudit(ctx context.Context, tx *sql.Tx, c audit.Chain, id string) (out audit.SignedEvent, err error) {
	key, e := auditAuthority(ctx, tx, c)
	if e != nil {
		return out, e
	}
	var wallet, actor string
	var sequence int64
	var hash, raw []byte
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,actor,sequence,event_hash,encoded FROM main.signed_audit_events WHERE instance_id=? AND event_id=?", c.Wallet.InstanceID, id).Scan(&wallet, &actor, &sequence, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	if wallet != string(c.Wallet.WalletID) || actor != string(c.Actor) {
		return out, core.ErrScopeMismatch
	}
	codec, e := canonical.NewAuditCodec()
	if e != nil {
		return out, e
	}
	out, e = codec.DecodeSignedAudit(raw)
	if e != nil || out.Event.Chain != c || out.Event.EventID != id || sequence != int64(out.Event.Sequence) || len(hash) != 32 {
		return audit.SignedEvent{}, core.ErrStorageFailure
	}
	h, e := codec.HashSignedAudit(out)
	if e != nil || !bytes.Equal(h[:], hash) {
		return audit.SignedEvent{}, core.ErrStorageFailure
	}
	sig, e := crypt.NewAuditSignatures(codec)
	if e != nil || sig.VerifyAudit(ctx, key, out) != nil {
		return audit.SignedEvent{}, core.ErrStorageFailure
	}
	return out, nil
}
func readAuditHead(ctx context.Context, tx *sql.Tx, c audit.Chain) (h audit.Head, err error) {
	h.Chain = c
	if _, e := auditAuthority(ctx, tx, c); e != nil {
		return audit.Head{}, e
	}
	var seq, count, max int64
	var hash []byte
	err = tx.QueryRowContext(ctx, "SELECT sequence,event_hash FROM main.audit_heads WHERE instance_id=? AND wallet_id=? AND actor=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor).Scan(&seq, &hash)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return audit.Head{}, err
	}
	if e := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(sequence),0) FROM main.signed_audit_events WHERE instance_id=? AND wallet_id=? AND actor=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor).Scan(&count, &max); e != nil {
		return audit.Head{}, e
	}
	if missing {
		if count != 0 {
			return audit.Head{}, core.ErrStorageFailure
		}
		return h, nil
	}
	if seq < 1 || count != seq || max != seq || len(hash) != 32 {
		return audit.Head{}, core.ErrStorageFailure
	}
	h.Sequence = core.StateVersion(seq)
	copy(h.Hash[:], hash)
	var id string
	if e := tx.QueryRowContext(ctx, "SELECT event_id FROM main.signed_audit_events WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, seq).Scan(&id); e != nil {
		return audit.Head{}, core.ErrStorageFailure
	}
	last, e := readAudit(ctx, tx, c, id)
	if e != nil {
		return audit.Head{}, e
	}
	codec, _ := canonical.NewAuditCodec()
	digest, e := codec.HashSignedAudit(last)
	if e != nil || digest != h.Hash {
		return audit.Head{}, core.ErrStorageFailure
	}
	if seq > 1 {
		var previous []byte
		if e := tx.QueryRowContext(ctx, "SELECT event_hash FROM main.signed_audit_events WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, seq-1).Scan(&previous); e != nil || len(previous) != 32 || !bytes.Equal(previous, last.Event.PreviousHash[:]) {
			return audit.Head{}, core.ErrStorageFailure
		}
	}
	return h, nil
}
func (r *auditRepository) Head(ctx context.Context, c audit.Chain) (out audit.Head, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error { var e error; out, e = readAuditHead(ctx, tx, c); return e })
	if err != nil {
		return audit.Head{}, err
	}
	return
}
func (r *auditRepository) Get(ctx context.Context, c audit.Chain, id string) (out audit.SignedEvent, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !core.ValidToken(id, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
		var e error
		out, e = readAudit(ctx, tx, c, id)
		return e
	})
	if err != nil {
		return audit.SignedEvent{}, err
	}
	return
}
func (r *auditRepository) ListAfter(ctx context.Context, c audit.Chain, after uint64, limit int) (out []audit.SignedEvent, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if after > core.MaxVersion || limit < 1 || limit > 100 {
			return core.ErrInvalidArgument
		}
		if _, e := readAuditHead(ctx, tx, c); e != nil {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT event_id FROM main.signed_audit_events WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence>? ORDER BY sequence LIMIT ?", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(after), limit)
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
			v, e := readAudit(ctx, tx, c, id)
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
func (r *auditRepository) Append(ctx context.Context, expected audit.Head, v audit.SignedEvent) (out audit.Head, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if expected.Validate() != nil || v.Validate() != nil || expected.Chain != v.Event.Chain {
			return core.ErrInvalidArgument
		}
		codec, e := canonical.NewAuditCodec()
		if e != nil {
			return e
		}
		raw, e := codec.EncodeSignedAudit(v)
		if e != nil {
			return e
		}
		previous, e := readAudit(ctx, tx, v.Event.Chain, v.Event.EventID)
		if e == nil {
			old, _ := codec.EncodeSignedAudit(previous)
			if !bytes.Equal(old, raw) {
				return core.ErrIdempotencyConflict
			}
			h, e := codec.HashSignedAudit(previous)
			out = audit.Head{Chain: v.Event.Chain, Sequence: v.Event.Sequence, Hash: h}
			return e
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		current, e := readAuditHead(ctx, tx, expected.Chain)
		if e != nil {
			return e
		}
		if current != expected || uint64(current.Sequence) >= core.MaxVersion || v.Event.Sequence != current.Sequence+1 || v.Event.PreviousHash != current.Hash {
			return core.ErrVersionConflict
		}
		key, e := auditAuthority(ctx, tx, expected.Chain)
		if e != nil {
			return e
		}
		sig, e := crypt.NewAuditSignatures(codec)
		if e != nil {
			return e
		}
		if e = sig.VerifyAudit(ctx, key, v); e != nil {
			return e
		}
		if current.Sequence > 0 {
			var created string
			if e = tx.QueryRowContext(ctx, "SELECT encoded FROM main.signed_audit_events WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=?", expected.Chain.Wallet.InstanceID, expected.Chain.Wallet.WalletID, expected.Chain.Actor, int64(current.Sequence)).Scan(&created); e != nil {
				return e
			}
			last, e := codec.DecodeSignedAudit([]byte(created))
			if e != nil || v.Event.CreatedAt.Before(last.Event.CreatedAt) {
				return core.ErrInvalidArgument
			}
		}
		hash, e := codec.HashSignedAudit(v)
		if e != nil {
			return e
		}
		c := expected.Chain
		if current.Sequence == 0 {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.audit_heads(instance_id,wallet_id,actor,sequence,event_hash) VALUES(?,?,?,?,?)", c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(v.Event.Sequence), hash[:])
		} else {
			var result sql.Result
			result, e = tx.ExecContext(ctx, "UPDATE main.audit_heads SET sequence=?,event_hash=? WHERE instance_id=? AND wallet_id=? AND actor=? AND sequence=? AND event_hash=?", int64(v.Event.Sequence), hash[:], c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, int64(current.Sequence), current.Hash[:])
			if e == nil {
				e = exactlyOne(result)
			}
		}
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.signed_audit_events(instance_id,event_id,wallet_id,actor,sequence,event_hash,encoded) VALUES(?,?,?,?,?,?,?)", c.Wallet.InstanceID, v.Event.EventID, c.Wallet.WalletID, c.Actor, int64(v.Event.Sequence), hash[:], raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		out = audit.Head{Chain: c, Sequence: v.Event.Sequence, Hash: hash}
		return nil
	})
	if err != nil {
		return audit.Head{}, err
	}
	return
}
