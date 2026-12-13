//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type mpcStore struct{ scope *transactionScope }

func (t *transactionPorts) MPCSessions() store.MPCSessionStore { return &mpcStore{t.scope} }

// Each database has one immutable local instance. This makes the two partial
// unique indexes equivalent to the domain's shared-instance conflict rule.
func sessionHost(ctx context.Context, tx *sql.Tx, d m.Descriptor) (core.InstanceID, error) {
	id, e := instanceIdentity(ctx, tx)
	if e != nil {
		return "", e
	}
	host, e := requireInstance(ctx, tx, id)
	if e != nil {
		return "", e
	}
	participant := d.Local.Device
	if host.NodeRole == core.RolePolicy {
		participant = d.Policy.Device
	}
	if host.Environment != d.Scope.Environment || id != participant.Instance || host.NodeRole != participant.Role {
		return "", core.ErrScopeMismatch
	}
	w, e := readWallet(ctx, tx, core.WalletRef{InstanceID: id, WalletID: d.Scope.WalletID}, host)
	if e != nil {
		return "", e
	}
	if w.Mode != core.WalletMPC2of2 {
		return "", core.ErrScopeMismatch
	}
	return id, nil
}
func (r *mpcStore) Create(ctx context.Context, d m.Descriptor, until identity.MessageTime) (out store.LeasedSession, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return mpcAtomic(ctx, tx, func() error { return insertSession(ctx, tx, d, until, "", &out) })
	})
	if err != nil {
		out = store.LeasedSession{}
	}
	return
}
func insertSession(ctx context.Context, tx *sql.Tx, d m.Descriptor, until identity.MessageTime, predecessor string, out *store.LeasedSession) error {
	if d.Validate() != nil || until <= d.CreatedAt || until > d.ExpiresAt {
		return core.ErrInvalidArgument
	}
	if e := checkRetryGrant(ctx, tx, d, d.CreatedAt); e != nil {
		return e
	}
	host, e := sessionHost(ctx, tx, d)
	if e != nil {
		return e
	}
	var frozen bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM device_recoveries r JOIN wallet_metadata w USING(instance_id,wallet_id)
 WHERE r.instance_id=? AND r.wallet_id=? AND (w.state!='ACTIVE' OR NOT EXISTS(
 SELECT 1 FROM peer_records p WHERE p.instance_id=r.instance_id AND p.record_id=r.recovery_id
 AND p.kind='RECOVERY_DEVICE_COMPLETED')))`, host, d.Scope.WalletID).Scan(&frozen); e != nil {
		return e
	}
	if frozen {
		var allowed bool
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM device_replacements WHERE instance_id=? AND wallet_id=? AND session_id=? AND confirmed=0)", host, d.Scope.WalletID, d.Scope.SessionID).Scan(&allowed); e != nil {
			return e
		}
		if d.Scope.Operation.Kind == m.Sign && d.Scope.Operation.AuthorizationKind == "owner_recovery" {
			e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM recovery_cancellation_plans WHERE instance_id=? AND wallet_id=? AND request_id=?)", host, d.Scope.WalletID, d.Scope.Operation.RequestID).Scan(&allowed)
			if e != nil {
				return e
			}
		} else if d.Scope.Operation.Kind != m.Refresh {
			allowed = false
		}
		if !allowed {
			return core.ErrAuthorizationDenied
		}
	}
	if d.Scope.Operation.Kind == m.Refresh || d.Scope.Operation.Kind == m.Sign {
		var pending bool
		e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mpc_refresh_candidates r JOIN mpc_active_configs a ON a.instance_id=r.instance_id AND a.wallet_id=r.wallet_id AND a.config_id=r.old_config_id WHERE r.instance_id=? AND (r.wallet_id=? OR r.key_ref=?) AND NOT EXISTS(SELECT 1 FROM refresh_operations f WHERE f.session_id=r.session_id AND f.finished=1)) OR EXISTS(SELECT 1 FROM refresh_operations WHERE instance_id=? AND wallet_id=? AND finished=0)`, host, d.Scope.WalletID, d.Scope.KeyRef, host, d.Scope.WalletID).Scan(&pending)
		if e != nil {
			return e
		}
		if pending {
			return core.ErrInvalidTransition
		}
	}
	codec, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return e
	}
	raw, e := codec.EncodeDescriptor(d)
	if e != nil {
		return e
	}
	hash, e := codec.HashDescriptor(d)
	if e != nil {
		return e
	}
	record := m.Record{Descriptor: d, DescriptorHash: hash, State: m.Created, Version: 1, UpdatedAt: d.CreatedAt}
	result, e := tx.ExecContext(ctx, `INSERT INTO main.mpc_sessions(session_id,instance_id,wallet_id,key_ref,descriptor,descriptor_hash,state,version,updated_at,lease_until,failure,outcome) SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM mpc_opening_stops WHERE session_id=? OR (next_id=? AND session_id!=?)) ON CONFLICT DO NOTHING`, d.Scope.SessionID, host, d.Scope.WalletID, d.Scope.KeyRef, raw, hash[:], record.State, 1, d.CreatedAt, until, "", record.OutcomeHash[:], d.Scope.SessionID, d.Scope.SessionID, predecessor)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return core.ErrAlreadyExists
	}
	*out = store.LeasedSession{Record: record, Until: until}
	return appendKeygenEvent(ctx, tx, record)
}
func readMPC(ctx context.Context, tx *sql.Tx, id string) (out store.LeasedSession, err error) {
	out, err = scanMPCSnapshot(ctx, tx, id, true)
	if err == nil {
		err = checkRecordedStops(ctx, tx, id)
	}
	if err == nil {
		err = checkRecordedRetries(ctx, tx, id)
	}
	if err != nil {
		return store.LeasedSession{}, err
	}
	return out, nil
}
func readMPCRow(ctx context.Context, tx *sql.Tx, id string) (out store.LeasedSession, err error) {
	return scanMPCSnapshot(ctx, tx, id, false)
}

func scanMPCSnapshot(ctx context.Context, tx *sql.Tx, id string, includeRunningTime bool) (out store.LeasedSession, err error) {
	if !m.ValidSessionID(id) {
		return out, core.ErrInvalidArgument
	}
	var raw, hash, outcome []byte
	var host core.InstanceID
	var wallet core.WalletID
	var key string
	r := &out.Record
	const columns = "instance_id,wallet_id,key_ref,descriptor,descriptor_hash,state,version,updated_at,lease_until,failure,outcome"
	start := "0"
	if includeRunningTime {
		start = "coalesce((SELECT started_ms FROM main.mpc_running_times WHERE session_id=mpc_sessions.session_id),0)"
	}
	query := "SELECT " + columns + "," + start + " FROM main.mpc_sessions WHERE session_id=?" +
		" UNION ALL SELECT " + columns + ",0 FROM main.mpc_opening_stops WHERE session_id=? AND local_receipt IS NOT NULL"
	err = tx.QueryRowContext(ctx, query, id, id).Scan(&host, &wallet, &key, &raw, &hash, &r.State, &r.Version, &r.UpdatedAt, &out.Until, &r.Failure, &outcome, &out.RunningSinceMS)
	if err != nil {
		return store.LeasedSession{}, rowError(err)
	}
	codec, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return store.LeasedSession{}, e
	}
	d, e := codec.DecodeDescriptor(raw)
	if e != nil {
		return store.LeasedSession{}, core.ErrStorageFailure
	}
	digest, e := codec.HashDescriptor(d)
	if e != nil || !bytes.Equal(hash, digest[:]) || len(outcome) != 32 || d.Scope.SessionID != id || d.Scope.WalletID != wallet || d.Scope.KeyRef != key || out.Until <= d.CreatedAt || out.Until > d.ExpiresAt {
		return store.LeasedSession{}, core.ErrStorageFailure
	}
	actual, e := sessionHost(ctx, tx, d)
	if e != nil {
		return store.LeasedSession{}, e
	}
	if actual != host {
		return store.LeasedSession{}, core.ErrStorageFailure
	}
	r.Descriptor, r.DescriptorHash = d, digest
	copy(r.OutcomeHash[:], outcome)
	if r.Validate() != nil {
		return store.LeasedSession{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *mpcStore) Get(ctx context.Context, id string) (out store.LeasedSession, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error { var e error; out, e = readMPC(ctx, tx, id); return e })
	if err != nil {
		out = store.LeasedSession{}
	}
	return
}
func (r *mpcStore) CompareAndSet(ctx context.Context, old, next m.Record) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := m.CheckRecordAdvance(old, next); e != nil {
			return e
		}
		s, e := readMPC(ctx, tx, old.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if s.Record != old {
			return core.ErrVersionConflict
		}
		if old == next {
			return nil
		}
		if next.UpdatedAt >= s.Until && next.State != m.Unknown && next.State != m.Aborted {
			return core.ErrInvalidTransition
		}
		return mpcAtomic(ctx, tx, func() error {
			if next.State == m.Running {
				if e := checkRetryGrant(ctx, tx, old.Descriptor, next.UpdatedAt); e != nil {
					return e
				}
				if _, e := tx.ExecContext(ctx, "INSERT INTO mpc_running_times(session_id,started_ms) VALUES(?,?)", old.Descriptor.Scope.SessionID, next.UpdatedAt); e != nil {
					return e
				}
				if e := allocateStart(ctx, tx, old.Descriptor); e != nil {
					return e
				}
			}
			result, e := tx.ExecContext(ctx, `UPDATE main.mpc_sessions SET state=?,version=?,updated_at=?,failure=?,outcome=? WHERE session_id=? AND version=? AND state=? AND descriptor_hash=?`, next.State, next.Version, next.UpdatedAt, next.Failure, next.OutcomeHash[:], old.Descriptor.Scope.SessionID, old.Version, old.State, old.DescriptorHash[:])
			if e != nil {
				return e
			}
			n, e := result.RowsAffected()
			if e != nil {
				return e
			}
			if n != 1 {
				return core.ErrVersionConflict
			}
			return appendKeygenEvent(ctx, tx, next)
		})
	})
}
func (r *mpcStore) Consume(ctx context.Context, h m.Header, now identity.MessageTime) (fresh bool, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		s, e := readMPC(ctx, tx, h.Scope.SessionID)
		if e != nil {
			return e
		}
		if s.Record.State != m.Running || now < s.Record.UpdatedAt || now >= s.Until {
			return core.ErrInvalidTransition
		}
		if e = s.Record.Descriptor.ValidateHeader(h, h.Sender.Role, now); e != nil {
			return e
		}
		c, e := canonical.NewMPCEnvelopeCodec()
		if e != nil {
			return e
		}
		hash, e := c.HashMPCHeader(h)
		if e != nil {
			return e
		}
		var prior, ph []byte
		var round uint64
		e = tx.QueryRowContext(ctx, `SELECT header_hash,payload_hash,round FROM main.mpc_message_dedup WHERE session_id=? AND sender_party=? AND message_id=?`, h.Scope.SessionID, h.Sender.PartyID, h.MessageID).Scan(&prior, &ph, &round)
		if e == nil {
			if !bytes.Equal(prior, hash[:]) || !bytes.Equal(ph, h.PayloadHash[:]) || round != h.Round {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if e != sql.ErrNoRows {
			return e
		}
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.mpc_message_dedup WHERE session_id=?", h.Scope.SessionID).Scan(&count); e != nil {
			return e
		}
		if count >= 4096 {
			return core.ErrInvalidTransition
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO main.mpc_message_dedup(session_id,sender_party,message_id,round,header_hash,payload_hash) VALUES(?,?,?,?,?,?)`, h.Scope.SessionID, h.Sender.PartyID, h.MessageID, h.Round, hash[:], h.PayloadHash[:])
		fresh = e == nil
		return e
	})
	return fresh && err == nil, err
}
