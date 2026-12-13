//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypto "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type taskStore struct{ scope *transactionScope }

func (t *transactionPorts) OwnerTasks() store.OwnerTaskStore { return &taskStore{t.scope} }

func verifyTask(ctx context.Context, tx *sql.Tx, host core.InstanceID, q p.SignedTask, active bool) error {
	t := q.Task
	codec, _ := canonical.NewPairingCodec()
	hash, e := codec.HashOwnerTask(t)
	if e != nil || q.CheckProofScope(hash) != nil {
		return core.ErrAuthenticationFailed
	}
	parent, e := requireInstance(ctx, tx, host)
	if e != nil {
		return e
	}
	own := t.Pair.Devices.Local
	if parent.NodeRole == core.RolePolicy {
		own = t.Pair.Devices.Policy
	}
	if own.Instance != host || own.Role != parent.NodeRole || parent.Environment != t.Pair.Environment {
		return core.ErrScopeMismatch
	}
	h := q.Proof.Message.Header
	owner, e := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: host, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
	if e != nil || owner.Key.KeyID != h.KeyID || active && owner.Status != identity.CredentialActive {
		return core.ErrAuthenticationFailed
	}
	id, _ := canonical.New()
	sig, _ := crypto.New(id)
	return sig.VerifyOwnerCommand(ctx, owner.Key.PublicKey, q.Proof)
}

const taskColumns = "body,proof,phase,coalesce(session_id,''),task_id,kind,pairing_id,establish_pair,wallet_id,key_ref"

func scanTask(ctx context.Context, tx *sql.Tx, host core.InstanceID, row *sql.Row) (out p.TaskRecord, err error) {
	var raw, proof []byte
	var id, kind, pid, wallet, key string
	var establish bool
	if e := row.Scan(&raw, &proof, &out.Phase, &out.SessionID, &id, &kind, &pid, &establish, &wallet, &key); e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewPairingCodec()
	pc, _ := canonical.New()
	out.Task, err = c.DecodeOwnerTask(raw)
	if err != nil {
		return p.TaskRecord{}, core.ErrStorageFailure
	}
	out.Proof, err = pc.DecodeSignedOwnerCommand(proof)
	t := out.Task
	if err != nil || verifyTask(ctx, tx, host, out.SignedTask, false) != nil || id != string(t.ID) || kind != string(t.Kind) || pid != t.Pair.PairingID || establish != t.EstablishPair || wallet != string(t.Wallet.WalletID) || key != t.Wallet.KeyRef ||
		(out.SessionID != "" && !m.ValidSessionID(out.SessionID)) {
		return p.TaskRecord{}, core.ErrStorageFailure
	}
	out.ProofHash = identity.MessageDigest(authenticatedEnvelopeHash(identity.DomainOwnerCommand, proof))
	out.Renewal, err = readTaskRenewals(ctx, tx, host, out)
	return out, err
}
func readTask(ctx context.Context, tx *sql.Tx, host core.InstanceID, id core.OperationID) (p.TaskRecord, error) {
	return scanTask(ctx, tx, host, tx.QueryRowContext(ctx, "SELECT "+taskColumns+" FROM owner_wallet_tasks WHERE instance_id=? AND task_id=?", host, id))
}
func readTaskPair(ctx context.Context, tx *sql.Tx, host core.InstanceID, pid string) (p.TaskRecord, error) {
	return scanTask(ctx, tx, host, tx.QueryRowContext(ctx, "SELECT "+taskColumns+" FROM owner_wallet_tasks WHERE instance_id=? AND pairing_id=? AND establish_pair=1", host, pid))
}
func (s *taskStore) Get(ctx context.Context, host core.InstanceID, id core.OperationID) (out p.TaskRecord, e error) {
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error { var x error; out, x = readTask(c, tx, host, id); return x })
	return
}
func (s *taskStore) Pair(ctx context.Context, host core.InstanceID, pid string) (out p.TaskRecord, e error) {
	e = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		var x error
		out, x = readTaskPair(c, tx, host, pid)
		return x
	})
	return
}
func (s *taskStore) RecentForPair(ctx context.Context, host core.InstanceID, pid string) (out p.TaskRecord, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var x error
		out, x = scanTask(c, tx, host, tx.QueryRowContext(c, "SELECT "+taskColumns+" FROM owner_wallet_tasks WHERE instance_id=? AND pairing_id=? ORDER BY rowid DESC LIMIT 1", host, pid))
		return x
	})
	return
}
func (s *taskStore) Register(ctx context.Context, host core.InstanceID, q p.SignedTask) (out p.TaskRecord, e error) {
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if x := verifyTask(c, tx, host, q, true); x != nil {
			return x
		}
		t := q.Task
		old, x := readTask(c, tx, host, t.ID)
		if x == nil {
			if old.SignedTask != q {
				return core.ErrIdempotencyConflict
			}
			out = old
			return nil
		}
		if !errors.Is(x, core.ErrNotFound) {
			return x
		}
		if t.Kind != p.WalletBind {
			var previous bool
			x = tx.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM mpc_sessions WHERE wallet_id=? OR key_ref=?
 UNION ALL SELECT 1 FROM mpc_opening_stops WHERE wallet_id=? OR key_ref=?
 UNION ALL SELECT 1 FROM encrypted_secret_blobs WHERE instance_id=? AND wallet_id=? AND secret_type='mpc-config' AND deleted=0)`, t.Wallet.WalletID, t.Wallet.KeyRef, t.Wallet.WalletID, t.Wallet.KeyRef, host, t.Wallet.WalletID).Scan(&previous)
			if x != nil {
				return x
			}
			if previous {
				return core.ErrWalletCreationUncertain
			}
		}
		if t.EstablishPair {
			var n int
			if x = tx.QueryRowContext(c, "SELECT count(*) FROM pairing_sessions WHERE instance_id=? AND pairing_id=?", host, t.Pair.PairingID).Scan(&n); x != nil {
				return x
			}
			if n != 0 {
				return core.ErrAlreadyExists
			}
		}
		codec, _ := canonical.NewPairingCodec()
		pc, _ := canonical.New()
		raw, x := codec.EncodeOwnerTask(t)
		if x != nil {
			return x
		}
		proof, x := pc.EncodeSignedOwnerCommand(q.Proof)
		if x != nil {
			return x
		}
		_, x = tx.ExecContext(c, "INSERT INTO owner_wallet_tasks(instance_id,task_id,kind,pairing_id,establish_pair,wallet_id,key_ref,body,proof,phase) VALUES(?,?,?,?,?,?,?,?,?,?)", host, t.ID, t.Kind, t.Pair.PairingID, t.EstablishPair, t.Wallet.WalletID, t.Wallet.KeyRef, raw, proof, p.TaskAuthorized)
		if x != nil {
			return insertError(x)
		}
		_, x = tx.ExecContext(c, "INSERT INTO owner_task_events(instance_id,task_id,phase) VALUES(?,?,?)", host, t.ID, p.TaskAuthorized)
		out = p.TaskRecord{SignedTask: q, Phase: p.TaskAuthorized, ProofHash: identity.MessageDigest(authenticatedEnvelopeHash(identity.DomainOwnerCommand, proof))}
		return x
	})
	return
}
func (s *taskStore) Advance(ctx context.Context, host core.InstanceID, id core.OperationID, next p.TaskPhase) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		r, e := readTask(c, tx, host, id)
		if e != nil {
			return e
		}
		if r.Phase == next {
			return nil
		}
		if !r.Phase.Next(next) {
			return core.ErrInvalidTransition
		}
		if _, e = tx.ExecContext(c, "UPDATE owner_wallet_tasks SET phase=? WHERE instance_id=? AND task_id=?", next, host, id); e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO owner_task_events(instance_id,task_id,phase) VALUES(?,?,?)", host, id, next)
		return e
	})
}
func (s *taskStore) CreationEvent(ctx context.Context, host core.InstanceID, id core.OperationID, state string) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		record, e := readPeerRecord(c, tx, host, peer.CreationRecord, string(id))
		if e != nil || record.Body.State != state {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(c, "INSERT INTO owner_task_events(instance_id,task_id,phase) VALUES(?,?,?)", host, id, state)
		return e
	})
}
func (s *taskStore) OpeningNomination(ctx context.Context, id string) (next string, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		return rowError(tx.QueryRowContext(c, "SELECT next_id FROM mpc_opening_stops WHERE session_id=?", id).Scan(&next))
	})
	return
}
func (s *taskStore) AssignSession(ctx context.Context, host core.InstanceID, id core.OperationID, sid string) error {
	if !m.ValidSessionID(sid) {
		return core.ErrInvalidArgument
	}
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		r, e := readTask(c, tx, host, id)
		if e != nil {
			return e
		}
		if r.Phase != p.TaskWalletConfirmed || r.Task.Kind == p.WalletBind {
			return core.ErrAuthorizationDenied
		}
		if r.SessionID == sid {
			return nil
		}
		if r.SessionID != "" {
			return core.ErrIdempotencyConflict
		}
		var candidate bool
		if e = tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM encrypted_secret_blobs WHERE instance_id=? AND wallet_id=? AND secret_type='mpc-config' AND deleted=0)", host, r.Task.Wallet.WalletID).Scan(&candidate); e != nil {
			return e
		}
		if candidate {
			return core.ErrWalletCreationUncertain
		}
		_, e = tx.ExecContext(c, "UPDATE owner_wallet_tasks SET session_id=? WHERE instance_id=? AND task_id=?", sid, host, id)
		return e
	})
}
func (s *taskStore) Events(ctx context.Context, host core.InstanceID, id core.OperationID, after uint64) (out []store.TaskEvent, e error) {
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		rows, x := tx.QueryContext(c, "SELECT cursor,phase FROM owner_task_events WHERE instance_id=? AND task_id=? AND cursor>? ORDER BY cursor LIMIT 16", host, id, after)
		if x != nil {
			return x
		}
		defer rows.Close()
		for rows.Next() {
			var v store.TaskEvent
			if x = rows.Scan(&v.Cursor, &v.Phase); x != nil {
				return x
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return
}
func (s *taskStore) Pending(ctx context.Context, host core.InstanceID, after string, limit int, enableMPC, enableCommit bool) (out []core.OperationID, e error) {
	if limit < 1 || limit > 100 {
		return nil, core.ErrInvalidArgument
	}
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		const dueTasks = `SELECT t.task_id FROM owner_wallet_tasks t
 WHERE t.instance_id=? AND t.task_id>? AND (
   t.phase!='WALLET_CONFIRMED' OR
   (? AND t.kind!='WALLET_BIND' AND (
     t.session_id IS NULL OR EXISTS (
       SELECT 1 FROM mpc_sessions s WHERE s.session_id=t.session_id AND (
         (s.state IN ('CREATED','UNKNOWN') AND NOT EXISTS (
           SELECT 1 FROM mpc_execution_starts e WHERE e.session_id=s.session_id
         )) OR
         (? AND (s.state='COMPLETED' OR s.state IN ('UNKNOWN','ABORTED') AND EXISTS(SELECT 1 FROM mpc_creation_slots slot WHERE slot.instance_id=t.instance_id AND slot.task_id=t.task_id)
             AND NOT EXISTS(SELECT 1 FROM mpc_keygen_events disposition WHERE disposition.session_id=s.session_id AND disposition.kind='OWNER_REAUTH_REQUIRED')) AND NOT EXISTS (
           SELECT 1 FROM peer_records r WHERE r.instance_id=t.instance_id
             AND r.kind='TASK_CREATION' AND r.record_id=t.task_id AND r.version>=3
         ))
       )
     )
   ))
 ) ORDER BY t.task_id LIMIT ?`
		rows, x := tx.QueryContext(c, dueTasks, host, after, enableMPC, enableCommit, limit)
		if x != nil {
			return x
		}
		defer rows.Close()
		for rows.Next() {
			var id core.OperationID
			if x = rows.Scan(&id); x != nil {
				return x
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return
}
