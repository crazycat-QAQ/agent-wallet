//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// A rejected handoff/start is atomic even when a UOW caller handles its error.
func mpcAtomic(ctx context.Context, tx *sql.Tx, fn func() error) error {
	if _, e := tx.ExecContext(ctx, "SAVEPOINT mpc_transition"); e != nil {
		return e
	}
	e := fn()
	if e != nil {
		if _, x := tx.ExecContext(ctx, "ROLLBACK TO mpc_transition"); x != nil {
			return core.ErrStorageFailure
		}
	}
	if _, x := tx.ExecContext(ctx, "RELEASE mpc_transition"); x != nil {
		return core.ErrStorageFailure
	}
	return e
}
func allocateStart(ctx context.Context, tx *sql.Tx, d m.Descriptor) error {
	var creation, grant any
	if d.Scope.Operation.Kind == m.Keygen {
		creation, grant = d.Scope.Operation.WalletCreationID, d.Scope.Operation.OwnerCommandHash[:]
	}
	result, e := tx.ExecContext(ctx, `INSERT INTO mpc_execution_starts(session_id,creation_id,owner_hash,legacy) SELECT ?,?,?,0 WHERE NOT EXISTS(SELECT 1 FROM mpc_opening_stops WHERE session_id=?) ON CONFLICT DO NOTHING`, d.Scope.SessionID, creation, grant, d.Scope.SessionID)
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
	return nil
}

// Called at process boot while the instance directory is exclusively owned.
func (r *mpcStore) Interrupt(ctx context.Context, now identity.MessageTime) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if now == 0 || now > identity.MaxMessageTime {
			return core.ErrInvalidArgument
		}
		return mpcAtomic(ctx, tx, func() error {
			if e := interruptKeygenEvents(ctx, tx, now); e != nil {
				return e
			}
			_, e := tx.ExecContext(ctx, `UPDATE mpc_sessions SET state='UNKNOWN',failure='PROCESS_RESTARTED',updated_at=max(updated_at,?),version=version+1 WHERE state IN ('OPENING','AUTHENTICATED','RUNNING')`, now)
			return e
		})
	})
}
func (r *mpcStore) Fence(ctx context.Context, id string, next m.Descriptor, now identity.MessageTime) (out m.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return mpcAtomic(ctx, tx, func() error {
			old, e := readMPC(ctx, tx, id)
			if e != nil {
				return e
			}
			if e = m.ValidateSuccessor(old.Record.Descriptor, next); e != nil {
				return e
			}
			if e = next.ValidateAt(now); e != nil {
				return e
			}
			codec, e := canonical.NewMPCEnvelopeCodec()
			if e != nil {
				return e
			}
			hash, e := codec.HashDescriptor(next)
			if e != nil {
				return e
			}
			var mathRetired bool
			if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mpc_keygen_events WHERE session_id=? AND kind='OWNER_REAUTH_REQUIRED' UNION ALL SELECT 1 FROM mpc_disposition_proofs WHERE session_id=?)", id, id).Scan(&mathRetired); e != nil {
				return e
			}
			if mathRetired {
				return core.ErrInvalidTransition
			}
			var saved []byte
			var nominated string
			e = tx.QueryRowContext(ctx, "SELECT next_id,next_hash FROM mpc_opening_stops WHERE session_id=?", id).Scan(&nominated, &saved)
			if e == nil {
				if nominated != next.Scope.SessionID || !bytes.Equal(saved, hash[:]) {
					return core.ErrIdempotencyConflict
				}
				out = old.Record
				return nil
			}
			if e != sql.ErrNoRows {
				return e
			}
			var exceedsGrant bool
			if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mpc_keygen_retry_grants WHERE current_id=? AND valid_until<?)`, id, next.ExpiresAt).Scan(&exceedsGrant); e != nil {
				return e
			}
			if exceedsGrant {
				return core.ErrAuthorizationDenied
			}
			// A permanent, already used or nominated ID can never be installed.
			// Reject it BEFORE irreversibly nominating it in the stop receipt.
			var used int
			e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mpc_sessions WHERE session_id=? UNION ALL SELECT 1 FROM mpc_opening_stops WHERE session_id=? OR next_id=? UNION ALL SELECT 1 FROM mpc_keygen_events WHERE successor_id=? AND kind='OWNER_REAUTH_REQUIRED' UNION ALL SELECT 1 FROM mpc_disposition_proofs WHERE next_id=?)`, next.Scope.SessionID, next.Scope.SessionID, next.Scope.SessionID, next.Scope.SessionID, next.Scope.SessionID).Scan(&used)
			if e != nil {
				return e
			}
			if used != 0 {
				return core.ErrAlreadyExists
			}
			var count int
			if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM mpc_execution_starts WHERE session_id=?", id).Scan(&count); e != nil {
				return e
			}
			if count != 0 || old.Record.State == m.Running || old.Record.State == m.Aborted || old.Record.State == m.Completed {
				return core.ErrInvalidTransition
			}
			out = old.Record
			if out.State != m.Unknown {
				out, e = out.Advance(m.Unknown, m.DeliveryUnknown, identity.MessageDigest{}, now)
				if e != nil {
					return e
				}
				result, e := tx.ExecContext(ctx, "UPDATE mpc_sessions SET state='UNKNOWN',failure=?,version=?,updated_at=? WHERE session_id=? AND version=?", out.Failure, out.Version, now, id, old.Record.Version)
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
				if e = appendKeygenEvent(ctx, tx, out); e != nil {
					return e
				}
			}
			result, e := tx.ExecContext(ctx, `INSERT INTO mpc_opening_stops(session_id,next_id,next_hash,instance_id,wallet_id,key_ref,descriptor,descriptor_hash,state,version,updated_at,lease_until,failure,outcome)
 SELECT session_id,?,?,instance_id,wallet_id,key_ref,descriptor,descriptor_hash,state,version,updated_at,lease_until,failure,outcome FROM mpc_sessions WHERE session_id=? AND version=? AND state='UNKNOWN' ON CONFLICT DO NOTHING`, next.Scope.SessionID, hash[:], id, out.Version)
			if e != nil {
				return e
			}
			n, e := result.RowsAffected()
			if e != nil {
				return e
			}
			if n != 1 {
				return core.ErrIdempotencyConflict
			}
			return nil
		})
	})
	if err != nil {
		out = m.Record{}
	}
	return
}
func verifyFence(ctx context.Context, tx *sql.Tx, id string, hash identity.MessageDigest) error {
	var saved []byte
	var started int
	e := tx.QueryRowContext(ctx, `SELECT next_hash,(SELECT count(*) FROM mpc_execution_starts WHERE session_id=?)+(SELECT count(*) FROM mpc_keygen_events WHERE session_id=? AND kind='OWNER_REAUTH_REQUIRED') FROM mpc_opening_stops WHERE session_id=?`, id, id, id).Scan(&saved, &started)
	if e != nil {
		return rowError(e)
	}
	if started != 0 || !bytes.Equal(saved, hash[:]) {
		return core.ErrScopeMismatch
	}
	return nil
}
func (r *mpcStore) CheckFence(ctx context.Context, id string, c m.Control) error {
	if c.Kind != m.StopOpening || c.Generation != 1 || c.Hash == (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error { return verifyFence(ctx, tx, id, c.Hash) })
}
func (r *mpcStore) Transfer(ctx context.Context, id string, next m.Descriptor, local, policy identity.SignedPeerEnvelope) (out store.LeasedSession, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return mpcAtomic(ctx, tx, func() error {
			old, e := readMPC(ctx, tx, id)
			if e != nil {
				return e
			}
			if old.Record.State != m.Unknown || m.ValidateSuccessor(old.Record.Descriptor, next) != nil {
				return core.ErrInvalidTransition
			}
			codec, e := canonical.NewMPCEnvelopeCodec()
			if e != nil {
				return e
			}
			hash, e := codec.HashDescriptor(next)
			if e != nil {
				return e
			}
			if e = verifyFence(ctx, tx, id, hash); e != nil {
				return e
			}
			wire, e := canonical.New()
			if e != nil {
				return e
			}
			if e = verifyStopReceipts(ctx, old.Record, next, hash, local, policy); e != nil {
				return e
			}
			l, e := wire.EncodeSignedPeerEnvelope(local)
			if e != nil {
				return e
			}
			p, e := wire.EncodeSignedPeerEnvelope(policy)
			if e != nil {
				return e
			}
			var sl, sp []byte
			if e = tx.QueryRowContext(ctx, "SELECT local_receipt,policy_receipt FROM mpc_opening_stops WHERE session_id=?", id).Scan(&sl, &sp); e != nil {
				return e
			}
			if sl != nil {
				if !bytes.Equal(sl, l) || !bytes.Equal(sp, p) {
					return core.ErrIdempotencyConflict
				}
				out, e = readMPC(ctx, tx, next.Scope.SessionID)
				if e == nil && out.Record.Descriptor != next {
					return core.ErrScopeMismatch
				}
				return e
			}
			// The immutable UNKNOWN metadata remains queryable in the dispositions
			// table. No outgoing/incoming round receipts can exist without a start.
			result, e := tx.ExecContext(ctx, "DELETE FROM mpc_sessions WHERE session_id=? AND state='UNKNOWN' AND version=?", id, old.Record.Version)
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
			if _, e = tx.ExecContext(ctx, "UPDATE mpc_opening_stops SET local_receipt=?,policy_receipt=? WHERE session_id=?", l, p, id); e != nil {
				return e
			}
			if _, e = tx.ExecContext(ctx, "UPDATE mpc_keygen_retry_grants SET current_id=? WHERE current_id=?", next.Scope.SessionID, id); e != nil {
				return e
			}
			if _, e = tx.ExecContext(ctx, "UPDATE owner_wallet_tasks SET session_id=? WHERE task_id=? AND session_id=?", next.Scope.SessionID, next.Scope.Operation.WalletCreationID, id); e != nil {
				return e
			}
			return insertSession(ctx, tx, next, next.ExpiresAt, id, &out)
		})
	})
	if err != nil {
		out = store.LeasedSession{}
	}
	return
}

func verifyStopReceipts(ctx context.Context, old m.Record, next m.Descriptor, hash identity.MessageDigest, local, policy identity.SignedPeerEnvelope) error {
	wire, e := canonical.New()
	if e != nil {
		return e
	}
	verifier, e := crypt.New(wire)
	if e != nil {
		return e
	}
	control := m.Control{Kind: m.StopOpening, Hash: hash, Generation: 1, Issued: next.CreatedAt, Expiry: next.ExpiresAt}
	for _, item := range []struct {
		part  m.Participant
		proof identity.SignedPeerEnvelope
	}{{next.Local, local}, {next.Policy, policy}} {
		expected, e := control.Message(old, item.part.Device.Role)
		if e != nil || item.proof.Message != expected || verifier.VerifyPeerEnvelope(ctx, item.part.Device.Key.PublicKey, item.proof) != nil {
			return core.ErrAuthenticationFailed
		}
	}
	return nil
}

// A handoff can be both the successor of one stop and the origin of another.
// Verify the two adjacent signed dispositions without walking a history chain.
func checkRecordedStops(ctx context.Context, tx *sql.Tx, id string) error {
	rows, e := tx.QueryContext(ctx, `SELECT session_id,next_id,next_hash,local_receipt,policy_receipt FROM mpc_opening_stops WHERE (session_id=? AND local_receipt IS NOT NULL) OR next_id=?`, id, id)
	if e != nil {
		return e
	}
	type disposition struct {
		old, next  string
		hash, a, b []byte
	}
	var stops []disposition
	for rows.Next() {
		var s disposition
		if e = rows.Scan(&s.old, &s.next, &s.hash, &s.a, &s.b); e != nil {
			rows.Close()
			return e
		}
		stops = append(stops, s)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, s := range stops {
		next, e := readMPCRow(ctx, tx, s.next)
		if e != nil {
			return core.ErrStorageFailure
		}
		if _, e = verifyRecordedStop(ctx, tx, s.old, next.Record.Descriptor, next.Record.DescriptorHash, s.hash, s.a, s.b); e != nil {
			return e
		}

	}
	return nil
}

func verifyRecordedStop(ctx context.Context, tx *sql.Tx, id string, next m.Descriptor, hash identity.MessageDigest, saved, aWire, bWire []byte) (m.Record, error) {
	var zero m.Record
	old, e := readMPCRow(ctx, tx, id)
	if e != nil || old.Record.State != m.Unknown || m.ValidateSuccessor(old.Record.Descriptor, next) != nil || !bytes.Equal(saved, hash[:]) || verifyFence(ctx, tx, id, hash) != nil {
		return zero, core.ErrStorageFailure
	}
	wire, e := canonical.New()
	if e != nil {
		return zero, e
	}
	a, e := wire.DecodeSignedPeerEnvelope(aWire)
	if e != nil {
		return zero, core.ErrStorageFailure
	}
	b, e := wire.DecodeSignedPeerEnvelope(bWire)
	if e != nil || verifyStopReceipts(ctx, old.Record, next, hash, a, b) != nil {
		return zero, core.ErrStorageFailure
	}
	return old.Record, nil
}
