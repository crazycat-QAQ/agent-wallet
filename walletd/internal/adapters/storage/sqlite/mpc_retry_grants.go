//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func validRetryGrant(g store.KeygenRetryGrant) bool {
	for _, id := range []string{g.PreviousID, g.NextID, g.IntentHash, g.PairingID} {
		if !m.ValidSessionID(id) {
			return false
		}
	}
	return g.PreviousID != g.NextID && g.ValidFrom > 0 && g.ValidUntil > g.ValidFrom && g.ValidUntil-g.ValidFrom <= m.MaxSessionLifetimeMillis && g.ValidUntil <= identity.MaxMessageTime
}

func matchesRetryIntent(old m.Record, nextID, hash string, from, until identity.MessageTime) bool {
	intent := peering.KeygenRetryIntent{PreviousID: old.Descriptor.Scope.SessionID, NextID: nextID, PreviousDescriptor: old.DescriptorHash, ValidFrom: from, ValidUntil: until, CreationID: old.Descriptor.Scope.Operation.WalletCreationID}
	digest, e := intent.Hash()
	return e == nil && hex.EncodeToString(digest[:]) == hash
}

func (r *mpcStore) KeygenRetry(ctx context.Context, previous string) (g store.KeygenRetryGrant, err error) {
	if !m.ValidSessionID(previous) {
		return g, core.ErrInvalidArgument
	}
	err = r.scope.use(ctx, func(call context.Context, tx *sql.Tx) error {
		var e error
		g, e = readKeygenGrant(call, tx, previous, false)
		return e
	})
	if err != nil {
		return store.KeygenRetryGrant{}, err
	}
	return g, nil
}

func (r *mpcStore) ClaimKeygenRetry(ctx context.Context, old m.Record, g store.KeygenRetryGrant) error {
	if old.Validate() != nil || old.Descriptor.Scope.SessionID != g.PreviousID || old.Descriptor.Scope.Operation.Kind != m.Keygen || (old.State != m.Unknown && old.State != m.Aborted) || !validRetryGrant(g) || !matchesRetryIntent(old, g.NextID, g.IntentHash, g.ValidFrom, g.ValidUntil) {
		return core.ErrInvalidTransition
	}
	return r.scope.use(ctx, func(call context.Context, tx *sql.Tx) error {
		return mpcAtomic(call, tx, func() error {
			prior, e := readMPC(call, tx, g.PreviousID)
			if e != nil {
				return e
			}
			if prior.Record != old {
				return core.ErrVersionConflict
			}
			proofs, e := verifyKeygenGrant(call, tx, old, g, true)
			if e != nil {
				return e
			}
			var nominated bool
			e = tx.QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM mpc_keygen_events WHERE session_id=? AND successor_id=? AND kind='OWNER_REAUTH_REQUIRED' AND local_retirement=? AND policy_retirement=?)`, g.PreviousID, g.NextID, proofs.local, proofs.policy).Scan(&nominated)
			if e != nil {
				return e
			}
			if !nominated {
				return core.ErrInvalidTransition
			}
			result, e := tx.ExecContext(call, `INSERT INTO mpc_keygen_retry_grants(previous_id,next_id,current_id,intent_hash,pairing_id,owner_proof,local_receipt,policy_receipt,valid_from,valid_until)
 SELECT ?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS
 (SELECT 1 FROM mpc_sessions WHERE session_id=? UNION ALL SELECT 1 FROM mpc_opening_stops WHERE next_id=? OR session_id=?) ON CONFLICT DO NOTHING`,
				g.PreviousID, g.NextID, g.NextID, g.IntentHash, g.PairingID, proofs.owner, proofs.local, proofs.policy, g.ValidFrom, g.ValidUntil, g.NextID, g.NextID, g.NextID)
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
			result, e = tx.ExecContext(call, "INSERT INTO mpc_keygen_events("+eventColumns+",kind,successor_id) SELECT "+eventColumns+",'REAUTH_RECORDED',? FROM mpc_keygen_events WHERE session_id=? AND version=? AND kind='SESSION_STATE'", g.NextID, g.PreviousID, old.Version)
			if e != nil {
				return e
			}
			n, e = result.RowsAffected()
			if e != nil {
				return e
			}
			if n != 1 {
				return core.ErrStorageFailure
			}
			if old.State == m.Unknown {
				result, e = tx.ExecContext(call, "UPDATE mpc_sessions SET retirement_id=? WHERE session_id=? AND state='UNKNOWN' AND version=? AND retirement_id IS NULL", g.PreviousID, g.PreviousID, old.Version)
				if e != nil {
					return e
				}
				n, e = result.RowsAffected()
				if e != nil {
					return e
				}
				if n != 1 {
					return core.ErrVersionConflict
				}
			}
			next := old.Descriptor
			next.Scope.SessionID = g.NextID
			raw, e := hex.DecodeString(g.IntentHash)
			if e != nil {
				return core.ErrStorageFailure
			}
			copy(next.Scope.Operation.OwnerCommandHash[:], raw)
			next.CreatedAt, next.ExpiresAt = g.ValidFrom, g.ValidUntil
			var staged store.LeasedSession
			if _, e = tx.ExecContext(call, "UPDATE owner_wallet_tasks SET session_id=? WHERE task_id=? AND session_id=?", g.NextID, old.Descriptor.Scope.Operation.WalletCreationID, g.PreviousID); e != nil {
				return e
			}
			return insertSession(call, tx, next, g.ValidUntil, "", &staged)
		})
	})
}

func (r *mpcStore) VerifyCurrentRetry(ctx context.Context, d m.Descriptor, now identity.MessageTime) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var previous string
		e := tx.QueryRowContext(c, "SELECT previous_id FROM mpc_keygen_retry_grants WHERE current_id=? AND intent_hash=?", d.Scope.SessionID, hex.EncodeToString(d.Scope.Operation.OwnerCommandHash[:])).Scan(&previous)
		if e != nil {
			return rowError(e)
		}
		grant, e := readKeygenGrant(c, tx, previous, true)
		if e != nil {
			return e
		}
		if grant.OwnerProof.Message.Header.BodyType != peering.TaskRetryBodyType {
			return core.ErrAuthorizationDenied
		}
		return checkRetryGrant(c, tx, d, now)
	})
}

// A nominated ID cannot be taken by another operation. Other attempts under
// the same creation task need their own, correctly scoped fresh bilateral grant.
func checkRetryGrant(ctx context.Context, tx *sql.Tx, d m.Descriptor, at identity.MessageTime) error {
	if e := checkCommittedSlots(ctx, tx, d.Scope); e != nil {
		return e
	}
	if e := checkRetiredSlots(ctx, tx, d.Scope); e != nil {
		return e
	}
	var previous, originalNext, currentID, hash string
	var from, until identity.MessageTime
	ownerHash := hex.EncodeToString(d.Scope.Operation.OwnerCommandHash[:])
	e := tx.QueryRowContext(ctx, "SELECT previous_id,next_id,current_id,intent_hash,valid_from,valid_until FROM mpc_keygen_retry_grants WHERE current_id=? OR intent_hash=?", d.Scope.SessionID, ownerHash).Scan(&previous, &originalNext, &currentID, &hash, &from, &until)
	if e == nil {
		old, e := readMPCRow(ctx, tx, previous)
		if e != nil {
			return e
		}
		if _, e = readKeygenGrant(ctx, tx, previous, true); e != nil {
			return e
		}
		if !matchesRetryIntent(old.Record, originalNext, hash, from, until) {
			return core.ErrStorageFailure
		}
		same := d
		same.Scope.SessionID = previous
		same.CreatedAt, same.ExpiresAt = old.Record.Descriptor.CreatedAt, old.Record.Descriptor.ExpiresAt
		same.Scope.Operation.OwnerCommandHash = old.Record.Descriptor.Scope.Operation.OwnerCommandHash
		if d.Scope.Operation.Kind != m.Keygen || currentID != d.Scope.SessionID || same != old.Record.Descriptor || ownerHash != hash || at < from || at >= until || d.CreatedAt < from || d.ExpiresAt > until {
			return core.ErrAuthorizationDenied
		}
		return verifyRetryNomination(ctx, tx, originalNext, d)
	}
	if e != sql.ErrNoRows {
		return e
	}
	var nominated bool
	e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mpc_keygen_events WHERE successor_id=? AND kind='OWNER_REAUTH_REQUIRED' UNION ALL SELECT 1 FROM mpc_disposition_proofs WHERE next_id=?)", d.Scope.SessionID, d.Scope.SessionID).Scan(&nominated)
	if e != nil {
		return e
	}
	if nominated {
		return core.ErrAuthorizationDenied
	}
	if d.Scope.Operation.Kind != m.Keygen {
		return nil
	}
	// The other node can have started even when this node did not. A
	// permanent retirement still fences the old grant on this node.
	var retired bool
	e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mpc_keygen_events WHERE wallet_id=? AND creation_id=? AND kind='OWNER_REAUTH_REQUIRED')", d.Scope.WalletID, d.Scope.Operation.WalletCreationID).Scan(&retired)
	if e != nil {
		return e
	}
	if retired {
		return core.ErrAuthorizationDenied
	}
	// Only a matching verified grant authorizes a successor after a start.
	// v30 has conservative markers with no indexed creation ID.
	rows, e := tx.QueryContext(ctx, `SELECT x.creation_id,s.descriptor FROM mpc_execution_starts x JOIN mpc_sessions s USING(session_id)
 WHERE s.wallet_id=? AND (x.creation_id=? OR x.legacy=1)`, d.Scope.WalletID, d.Scope.Operation.WalletCreationID)
	if e != nil {
		return e
	}
	defer rows.Close()
	codec, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return e
	}
	for rows.Next() {
		var creation sql.NullString
		var raw []byte
		if e = rows.Scan(&creation, &raw); e != nil {
			return e
		}
		if creation.Valid {
			return core.ErrAlreadyExists
		}
		old, e := codec.DecodeDescriptor(raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		if old.Scope.Operation.Kind == m.Keygen && old.Scope.Operation.WalletCreationID == d.Scope.Operation.WalletCreationID {
			return core.ErrAlreadyExists
		}
	}
	return rows.Err()
}

// The partial indexes omit slots that were retired by a signed disposition.
// Verify those dispositions when admitting another attempt on that wallet/key.
func checkRetiredSlots(ctx context.Context, tx *sql.Tx, scope m.Scope) error {
	rows, e := tx.QueryContext(ctx, "SELECT retirement_id FROM mpc_sessions WHERE retirement_id IS NOT NULL AND (wallet_id=? OR key_ref=?)", scope.WalletID, scope.KeyRef)
	if e != nil {
		return e
	}
	ids, e := keygenGrantIDs(rows)
	if e != nil {
		return e
	}
	for _, id := range ids {
		if _, e = readKeygenGrant(ctx, tx, id, false); e != nil {
			return e
		}
	}
	return nil
}

// A grant may move through proven unstarted openings. A mutable projection
// of the current ID alone must never authorize an unrelated attempt.
func verifyRetryNomination(ctx context.Context, tx *sql.Tx, original string, d m.Descriptor) error {
	if d.Scope.SessionID == original {
		return nil
	}
	codec, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return e
	}
	seen := make(map[string]bool)
	for d.Scope.SessionID != original {
		id := d.Scope.SessionID
		if seen[id] {
			return core.ErrStorageFailure
		}
		seen[id] = true
		var previous string
		var saved, a, b []byte
		e = tx.QueryRowContext(ctx, "SELECT session_id,next_hash,local_receipt,policy_receipt FROM mpc_opening_stops WHERE next_id=?", id).Scan(&previous, &saved, &a, &b)
		if e != nil {
			return core.ErrStorageFailure
		}
		hash, e := codec.HashDescriptor(d)
		if e != nil {
			return e
		}
		old, e := verifyRecordedStop(ctx, tx, previous, d, hash, saved, a, b)
		if e != nil {
			return e
		}
		d = old.Descriptor
	}
	return nil
}

// Use readMPCRow in the verifier to keep this check non-recursive.
func checkRecordedRetries(ctx context.Context, tx *sql.Tx, id string) error {
	rows, e := tx.QueryContext(ctx, "SELECT previous_id FROM mpc_keygen_retry_grants WHERE previous_id=? OR next_id=? OR current_id=?", id, id, id)
	if e != nil {
		return e
	}
	ids, e := keygenGrantIDs(rows)
	if e != nil {
		return e
	}
	for _, previous := range ids {
		if _, e = readKeygenGrant(ctx, tx, previous, false); e != nil {
			return e
		}
	}
	return nil
}

func keygenGrantIDs(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
