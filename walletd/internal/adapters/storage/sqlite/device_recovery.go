//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type deviceRecoveries struct{ scope *transactionScope }

func (t *transactionPorts) DeviceRecovery() storage.DeviceRecoveryRepository {
	return &deviceRecoveries{t.scope}
}
func (s *deviceRecoveries) Freeze(ctx context.Context, v r.DeviceRecovery) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		f := v.Freeze
		ref := core.WalletRef{InstanceID: f.Policy, WalletID: f.Wallet}
		if f.Validate() != nil || v.Proof.Validate() != nil || v.Proof.Message.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: f.Policy, WalletID: f.Wallet}) {
			return core.ErrScopeMismatch
		}
		parent, e := requireInstance(c, tx, f.Policy)
		if e != nil {
			return e
		}
		w, e := readWallet(c, tx, ref, parent)
		if e != nil {
			return e
		}
		if parent.NodeRole != core.RolePolicy || w.State != core.WalletRecoveryLocked {
			return core.ErrInvalidTransition
		}
		raw, e := json.Marshal(v)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO device_recoveries VALUES(?,?,?,?)", f.Policy, f.Wallet, f.ID, raw)
		if e != nil {
			return insertError(e)
		}
		_, e = tx.ExecContext(c, "INSERT INTO recovery_session_fences SELECT session_id,? FROM mpc_sessions WHERE instance_id=? AND wallet_id=?", f.ID, f.Policy, f.Wallet)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, `UPDATE mpc_sessions SET state='UNKNOWN',failure='PROTOCOL_UNKNOWN',updated_at=max(updated_at,?),version=version+1 WHERE instance_id=? AND wallet_id=? AND state IN ('CREATED','OPENING','AUTHENTICATED','RUNNING')`, v.Proof.Message.IssuedAt, f.Policy, f.Wallet)
		return e
	})
}
func (s *deviceRecoveries) Get(ctx context.Context, ref core.WalletRef) (v r.DeviceRecovery, err error) {
	err = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		var raw []byte
		e := tx.QueryRowContext(c, "SELECT record FROM device_recoveries WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&raw)
		if e != nil {
			return rowError(e)
		}
		if json.Unmarshal(raw, &v) != nil || v.Freeze.Validate() != nil || v.Freeze.Wallet != ref.WalletID || v.Freeze.Policy != ref.InstanceID {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}

func (s *deviceRecoveries) Begin(ctx context.Context, ref core.WalletRef, v storage.Replacement) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		f := v.Intent.Freeze
		if v.Intent.Validate() != nil || !m.ValidSessionID(v.Session) || ref.WalletID != f.Wallet {
			return core.ErrScopeMismatch
		}
		parent, e := requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		if ref.InstanceID == f.Policy && parent.NodeRole == core.RolePolicy {
			var id string
			e = tx.QueryRowContext(c, "SELECT recovery_id FROM device_recoveries WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&id)
			if e != nil || id != string(f.ID) {
				return core.ErrScopeMismatch
			}
			// Old handlers have lost their wallet binding and durable running state.
			// This frees only the already-fenced session mutex, not its quota record.
			_, e = tx.ExecContext(c, "UPDATE mpc_sessions SET recovery_fence=? WHERE session_id IN(SELECT session_id FROM recovery_session_fences WHERE recovery_id=?) AND state='UNKNOWN'", id, id)
			if e != nil {
				return e
			}
		} else if ref.InstanceID == f.NewLocal.Instance && parent.NodeRole == core.RoleLocal {
			if e = checkLocalHDRoot(c, tx, ref.InstanceID, v.Intent.Source.Root, v.Intent.Source.Chain); e != nil {
				return e
			}
			if e = checkMPCRoot(c, tx, ref.InstanceID, v.Intent.Source.Root, v.Intent.Source.Chain); e != nil {
				return e
			}
			result, e := tx.ExecContext(c, "UPDATE wallet_metadata SET state='RECOVERY_LOCKED',state_version=state_version+1 WHERE instance_id=? AND wallet_id=? AND mode='mpc_2of2' AND state='CREATE_PENDING' AND state_version=1", ref.InstanceID, ref.WalletID)
			if e != nil {
				return e
			}
			if e = exactlyOne(result); e != nil {
				return e
			}
		} else {
			return core.ErrScopeMismatch
		}
		raw, e := json.Marshal(v.Intent)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO device_replacements(instance_id,wallet_id,session_id,intent) VALUES(?,?,?,?)", ref.InstanceID, ref.WalletID, v.Session, raw)
		if e != nil {
			return insertError(e)
		}
		if parent.NodeRole == core.RoleLocal {
			_, e = tx.ExecContext(c, "INSERT INTO replacement_root_owners VALUES(?,?,?,?)", ref.InstanceID, ref.WalletID, v.Intent.Source.Root[:], v.Intent.Source.Chain[:])
		}
		return insertError(e)
	})
}
func (s *deviceRecoveries) Replacement(ctx context.Context, ref core.WalletRef) (v storage.Replacement, e error) {
	e = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		var raw []byte
		e := tx.QueryRowContext(c, "SELECT session_id,intent,confirmed FROM device_replacements WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&v.Session, &raw, &v.Confirmed)
		if e != nil {
			return rowError(e)
		}
		if json.Unmarshal(raw, &v.Intent) != nil || v.Intent.Validate() != nil || v.Intent.Freeze.Wallet != ref.WalletID {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
func (s *deviceRecoveries) Stage(ctx context.Context, sid string, v storage.ConfigCandidate) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		r, e := readMPCRow(c, tx, sid)
		if e != nil {
			return e
		}
		if r.Record.State != m.Running || r.Record.DescriptorHash != v.Descriptor || !validCandidate(v) {
			return core.ErrInvalidTransition
		}
		_, e = tx.ExecContext(c, "INSERT INTO replacement_candidates VALUES(?,?,?,?,?,?)", sid, v.Descriptor[:], v.ConfigID[:], v.RootPublic[:], v.ChainHash[:], v.EnvelopeHash[:])
		return insertError(e)
	})
}

func readReplacementIntent(c context.Context, tx *sql.Tx, id string) (v r.Transfer, e error) {
	var raw []byte
	e = tx.QueryRowContext(c, "SELECT intent FROM device_replacements WHERE session_id=?", id).Scan(&raw)
	if e != nil {
		return v, rowError(e)
	}
	if json.Unmarshal(raw, &v) != nil || v.Validate() != nil {
		return v, core.ErrScopeMismatch
	}
	return v, nil
}

func (s *deviceRecoveries) Activate(ctx context.Context, ref core.WalletRef, id core.OperationID, at identity.MessageTime) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		r, e := readPeerRecord(c, tx, ref.InstanceID, p.RecoveryCompleted, string(id))
		if e != nil {
			return e
		}
		var ev struct {
			Recovery core.OperationID
			Config   identity.MessageDigest
		}
		if json.Unmarshal(r.Body.Payload, &ev) != nil || ev.Recovery != id || r.Body.State != "RECOVERY_COMPLETED" || r.Body.UpdatedAt != at {
			return core.ErrScopeMismatch
		}
		d, mat, e := readActiveMPC(c, tx, ref)
		if e != nil {
			return e
		}
		if mat.Config != ev.Config {
			return core.ErrVersionConflict
		}
		binding, e := readPeerRecord(c, tx, ref.InstanceID, p.WalletBinding, string(ref.WalletID))
		if e != nil || binding.Body.State != "ACTIVE" || binding.Body.PairingID != r.Body.PairingID || binding.Body.SourceHash != r.Body.SourceHash {
			return core.ErrScopeMismatch
		}
		result, e := tx.ExecContext(c, "UPDATE wallet_metadata SET state='ACTIVE',state_version=state_version+1,updated_at=? WHERE instance_id=? AND wallet_id=? AND state='RECOVERY_LOCKED' AND EXISTS(SELECT 1 FROM device_replacements WHERE instance_id=? AND wallet_id=? AND session_id=? AND confirmed=1)", time.UnixMilli(int64(at)).UTC().Format(businessTimeLayout), ref.InstanceID, ref.WalletID, ref.InstanceID, ref.WalletID, d.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		return exactlyOne(result)
	})
}
