//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const eventColumns = "wallet_id,binding_hash,creation_id,session_id,descriptor_hash,version,state,failure,outcome,updated_at,start_allocated"

func appendKeygenEvent(ctx context.Context, tx *sql.Tx, r m.Record) error {
	d := r.Descriptor.Scope
	if d.Operation.Kind != m.Keygen {
		return nil
	}
	_, e := tx.ExecContext(ctx, "INSERT INTO mpc_keygen_events("+eventColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,EXISTS(SELECT 1 FROM mpc_execution_starts WHERE session_id=?))`,
		d.WalletID, d.WalletBindingHash[:], d.Operation.WalletCreationID, d.SessionID, r.DescriptorHash[:], r.Version, r.State, r.Failure, r.OutcomeHash[:], r.UpdatedAt, d.SessionID)
	return e
}

func interruptKeygenEvents(ctx context.Context, tx *sql.Tx, now identity.MessageTime) error {
	_, e := tx.ExecContext(ctx, "INSERT INTO mpc_keygen_events("+eventColumns+`)
 SELECT e.wallet_id,e.binding_hash,e.creation_id,s.session_id,s.descriptor_hash,s.version+1,'UNKNOWN','PROCESS_RESTARTED',zeroblob(32),max(s.updated_at,?),e.start_allocated
 FROM mpc_sessions s JOIN mpc_keygen_events e ON e.session_id=s.session_id AND e.version=s.version AND e.kind='SESSION_STATE'
 WHERE s.state IN ('OPENING','AUTHENTICATED','RUNNING')`, now)
	return e
}

func (r *mpcStore) LatestKeygen(ctx context.Context, scope store.KeygenReportScope, creation string) (store.KeygenEvent, error) {
	if !core.ValidToken(creation, core.MaxIdentifierBytes) {
		return store.KeygenEvent{}, core.ErrInvalidArgument
	}
	events, e := r.keygenEvents(ctx, scope.WalletID, scope.BindingHash, creation, 0)
	if e != nil {
		return store.KeygenEvent{}, e
	}
	if len(events) == 0 {
		return store.KeygenEvent{}, core.ErrNotFound
	}
	return events[0], nil
}

func (r *mpcStore) KeygenEvents(ctx context.Context, scope store.KeygenReportScope, after uint64) ([]store.KeygenEvent, error) {
	return r.keygenEvents(ctx, scope.WalletID, scope.BindingHash, "", after)
}

func (r *mpcStore) keygenEvents(ctx context.Context, wallet core.WalletID, binding identity.MessageDigest, creation string, after uint64) ([]store.KeygenEvent, error) {
	if !wallet.Valid() || binding == (identity.MessageDigest{}) || after > core.MaxVersion {
		return nil, core.ErrInvalidArgument
	}
	out := make([]store.KeygenEvent, 0)
	err := r.scope.use(ctx, func(call context.Context, tx *sql.Tx) error {
		query := "SELECT cursor,creation_id,session_id,descriptor_hash,version,state,failure,outcome,updated_at,start_allocated,kind,successor_id,proposal,local_retirement,policy_retirement FROM mpc_keygen_events WHERE wallet_id=? AND binding_hash=?"
		args := []any{wallet, binding[:]}
		if creation != "" {
			query += " AND creation_id=? ORDER BY cursor DESC LIMIT 1"
			args = append(args, creation)
		} else {
			query += " AND cursor>? ORDER BY cursor LIMIT ?"
			args = append(args, after, store.KeygenEventPage)
		}
		rows, e := tx.QueryContext(call, query, args...)
		if e != nil {
			return e
		}
		snapshots, e := scanKeygenEvents(rows)
		if e != nil {
			return e
		}
		for _, v := range snapshots {
			event, e := v.checked(call, tx, wallet, binding)
			if e != nil {
				return e
			}
			out = append(out, event)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type recordedKeygenEvent struct {
	public              store.KeygenEvent
	descriptor, outcome identity.MessageDigest
	retirement          retirementWire
}

func scanKeygenEvents(rows *sql.Rows) ([]recordedKeygenEvent, error) {
	defer rows.Close()
	var observations []recordedKeygenEvent
	for rows.Next() {
		var v recordedKeygenEvent
		e := &v.public
		var descriptor, outcome []byte
		if err := rows.Scan(&e.Cursor, &e.CreationID, &e.SessionID, &descriptor, &e.Version, &e.State, &e.Failure, &outcome, &e.UpdatedAt, &e.StartAllocated, &e.Kind, &e.SuccessorID, &v.retirement.intent, &v.retirement.a, &v.retirement.b); err != nil {
			return nil, err
		}
		if len(descriptor) != len(v.descriptor) || len(outcome) != len(v.outcome) || e.Cursor == 0 {
			return nil, core.ErrStorageFailure
		}
		copy(v.descriptor[:], descriptor)
		copy(v.outcome[:], outcome)
		observations = append(observations, v)
	}
	return observations, rows.Err()
}

func (v recordedKeygenEvent) checked(ctx context.Context, tx *sql.Tx, wallet core.WalletID, binding identity.MessageDigest) (store.KeygenEvent, error) {
	var zero store.KeygenEvent
	s, e := readMPC(ctx, tx, v.public.SessionID)
	if e != nil {
		return zero, e
	}
	current := s.Record
	scope := current.Descriptor.Scope
	event := v.public
	if event.Kind == "REAUTH_RECORDED" {
		var next string
		if e = tx.QueryRowContext(ctx, "SELECT next_id,intent_hash FROM mpc_keygen_retry_grants WHERE previous_id=?", event.SessionID).Scan(&next, &event.GrantHash); e != nil || next != event.SuccessorID || !m.ValidSessionID(next) {
			return zero, core.ErrStorageFailure
		}
	} else if event.Kind == "OWNER_REAUTH_REQUIRED" {
		if event.ProposalHash, e = checkRetirementEvent(ctx, current, event.SuccessorID, v.retirement); e != nil {
			return zero, e
		}
	} else if event.Kind != "SESSION_STATE" || event.SuccessorID != "" {
		return zero, core.ErrStorageFailure
	}
	if scope.WalletID != wallet || scope.WalletBindingHash != binding || scope.Operation.Kind != m.Keygen || scope.Operation.WalletCreationID != event.CreationID || current.DescriptorHash != v.descriptor || current.Version < event.Version || current.UpdatedAt < event.UpdatedAt {
		return zero, core.ErrStorageFailure
	}
	snapshot := current
	snapshot.State, snapshot.Failure, snapshot.Version, snapshot.UpdatedAt, snapshot.OutcomeHash = event.State, event.Failure, event.Version, event.UpdatedAt, v.outcome
	if snapshot.Validate() != nil || (current.Version == event.Version && snapshot != current) {
		return zero, core.ErrStorageFailure
	}
	if current.Version == event.Version {
		var started bool
		if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mpc_execution_starts WHERE session_id=?)", event.SessionID).Scan(&started); e != nil {
			return zero, e
		}
		if started != event.StartAllocated {
			return zero, core.ErrStorageFailure
		}
	}
	event.WalletID, event.KeyRef = wallet, scope.KeyRef
	event.DescriptorHash = hex.EncodeToString(v.descriptor[:])
	if v.outcome != (identity.MessageDigest{}) {
		event.OutcomeHash = hex.EncodeToString(v.outcome[:])
	}
	return event, nil
}
