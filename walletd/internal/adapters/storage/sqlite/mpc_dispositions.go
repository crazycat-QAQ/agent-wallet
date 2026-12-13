//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// RUNNING is the only state in which Stage can write material. A terminal
// record plus these durable absence checks fences even a stale goroutine.
func noConfigResult(c context.Context, tx *sql.Tx, r m.Record) error {
	sid := r.Descriptor.Scope.SessionID
	old, e := readMPC(c, tx, sid)
	if e != nil {
		return e
	}
	d := r.Descriptor
	if old.Record != r || (r.State != m.Unknown && r.State != m.Aborted) || d.Scope.Operation.Kind != m.Keygen {
		return core.ErrInvalidTransition
	}
	host, e := sessionHost(c, tx, d)
	if e != nil {
		return e
	}
	ref := core.WalletRef{InstanceID: host, WalletID: d.Scope.WalletID}
	if e = configOwner(c, tx, ref, core.OperationID(d.Scope.Operation.WalletCreationID)); e != nil {
		return e
	}
	var clear bool
	e = tx.QueryRowContext(c, `SELECT state='CREATE_PENDING' AND NOT EXISTS(SELECT 1 FROM mpc_config_candidates WHERE instance_id=w.instance_id AND task_id=?)
 AND NOT EXISTS(SELECT 1 FROM mpc_config_backups WHERE session_id=?)
 AND NOT EXISTS(SELECT 1 FROM mpc_active_configs WHERE instance_id=w.instance_id AND wallet_id=w.wallet_id)
 AND NOT EXISTS(SELECT 1 FROM wallet_key_envelopes WHERE instance_id=w.instance_id AND wallet_id=w.wallet_id)
 AND NOT EXISTS(SELECT 1 FROM encrypted_secret_blobs WHERE instance_id=w.instance_id AND wallet_id=w.wallet_id)
 AND NOT EXISTS(SELECT 1 FROM peer_records WHERE instance_id=w.instance_id AND kind='TASK_CREATION' AND record_id=?)
 AND NOT EXISTS(SELECT 1 FROM mpc_opening_stops WHERE session_id=?)
 FROM wallet_metadata w WHERE instance_id=? AND wallet_id=?`, d.Scope.Operation.WalletCreationID, sid, d.Scope.Operation.WalletCreationID, sid, host, ref.WalletID).Scan(&clear)
	if e != nil {
		return rowError(e)
	}
	if !clear {
		return core.ErrWalletCreationUncertain
	}
	return nil
}
func (s *configStore) NoResult(ctx context.Context, r m.Record) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error { return noConfigResult(c, tx, r) })
}
func verifyDisposition(c context.Context, r m.Record, role core.NodeRole, v storage.ConfigDisposition) error {
	n := v.Nomination
	hash, e := n.Hash()
	d := r.Descriptor
	if e != nil || n.PreviousID != d.Scope.SessionID || n.PreviousDescriptor != r.DescriptorHash || n.CreationID != d.Scope.Operation.WalletCreationID {
		return core.ErrScopeMismatch
	}
	if m.CheckKeygenRetirement(r, role, v.Proof, hash, identity.MessageTime(time.Now().UnixMilli())) != nil {
		return core.ErrAuthenticationFailed
	}
	codec, _ := canonical.New()
	sig, _ := crypt.New(codec)
	party := d.Local
	if role == core.RolePolicy {
		party = d.Policy
	}
	return sig.VerifyPeerEnvelope(c, party.Device.Key.PublicKey, v.Proof)
}
func disposition(c context.Context, tx *sql.Tx, r m.Record, role core.NodeRole) (storage.ConfigDisposition, error) {
	var out storage.ConfigDisposition
	var raw []byte
	sid := r.Descriptor.Scope.SessionID
	var next string
	e := tx.QueryRowContext(c, "SELECT next_id,proof FROM mpc_disposition_proofs WHERE session_id=? AND role=?", sid, role).Scan(&next, &raw)
	if e != nil {
		return out, rowError(e)
	}
	out.Nomination = peering.KeygenNomination{PreviousID: sid, NextID: next, PreviousDescriptor: r.DescriptorHash, CreationID: r.Descriptor.Scope.Operation.WalletCreationID}
	codec, _ := canonical.New()
	out.Proof, e = codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return out, e
	}
	return out, verifyDisposition(c, r, role, out)
}
func (s *configStore) Disposition(ctx context.Context, r m.Record, role core.NodeRole) (out storage.ConfigDisposition, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error { var e error; out, e = disposition(c, tx, r, role); return e })
	return
}
func (s *configStore) SaveDisposition(ctx context.Context, r m.Record, role core.NodeRole, v storage.ConfigDisposition) (out storage.ConfigDisposition, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if e := noConfigResult(c, tx, r); e != nil {
			return e
		}
		if e := verifyDisposition(c, r, role, v); e != nil {
			return e
		}
		old, e := disposition(c, tx, r, role)
		if e == nil {
			if old.Nomination != v.Nomination {
				return core.ErrIdempotencyConflict
			}
			out = old
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		codec, _ := canonical.New()
		raw, e := codec.EncodeSignedPeerEnvelope(v.Proof)
		if e != nil {
			return e
		}
		sid, next := v.Nomination.PreviousID, v.Nomination.NextID
		result, e := tx.ExecContext(c, `INSERT INTO mpc_disposition_proofs(session_id,role,next_id,proof) SELECT ?,?,?,?
 WHERE NOT EXISTS(SELECT 1 FROM mpc_disposition_proofs WHERE (session_id=? AND next_id!=?) OR (next_id=? AND session_id!=?))
 AND NOT EXISTS(SELECT 1 FROM mpc_sessions WHERE session_id=? UNION ALL SELECT 1 FROM mpc_opening_stops WHERE next_id=? OR session_id=?)`, sid, role, next, raw, sid, next, next, sid, next, next, next)
		if e != nil {
			return insertError(e)
		}
		if e = exactlyOne(result); e != nil {
			return e
		}
		out = v
		return nil
	})
	return
}
