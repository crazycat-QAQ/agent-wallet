//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	rm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"

	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func generation(c context.Context, tx *sql.Tx, ref core.WalletRef, sid string) (r m.Record, mat wallet.CreationMaterial, err error) {
	row, e := readMPCRow(c, tx, sid)
	if e != nil {
		return r, mat, e
	}
	r = row.Record
	host, e := sessionHost(c, tx, r.Descriptor)
	if e != nil || host != ref.InstanceID || r.Descriptor.Scope.WalletID != ref.WalletID {
		return r, mat, core.ErrScopeMismatch
	}
	if r.Descriptor.Scope.Operation.Kind == m.Keygen {
		mat, e = committedMaterial(c, tx, r)
		return r, mat, e
	}
	v, e := readRefreshOperation(c, tx, sid, &r)
	if e != nil {
		return r, mat, e
	}
	return refreshGeneration(c, tx, host, r, v)
}

func refreshGeneration(c context.Context, tx *sql.Tx, host core.InstanceID, r m.Record, v storage.RefreshOperation) (m.Record, wallet.CreationMaterial, error) {
	var mat wallet.CreationMaterial
	role := core.RoleLocal
	idx := 0
	commit := 5
	if host == r.Descriptor.Policy.Device.Instance {
		role = core.RolePolicy
		idx = 1
		commit = 4
	}
	ready := v.Statements[idx]
	if v.Statements[commit-1].Step != commit || ready.Step != idx+1 {
		return r, mat, core.ErrInvalidTransition
	}
	if e := checkLocalRefreshMaterial(c, tx, v, ready, role); e != nil {
		return r, mat, e
	}
	return r, wallet.CreationMaterial{Config: ready.Config, Backup: ready.Package, Public: wallet.CreationPublic{Root: ready.Root, Chain: ready.Chain, Parties: r.Descriptor.Scope.ParticipantSet}}, nil
}
func readActiveMPC(c context.Context, tx *sql.Tx, ref core.WalletRef) (m.Record, wallet.CreationMaterial, error) {
	var sid string
	e := tx.QueryRowContext(c, "SELECT session_id FROM device_replacements WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&sid)
	if e == nil {
		row, x := readMPCRow(c, tx, sid)
		if x != nil {
			return m.Record{}, wallet.CreationMaterial{}, x
		}
		v, x := readRefreshOperation(c, tx, sid, &row.Record)
		if x != nil {
			return m.Record{}, wallet.CreationMaterial{}, x
		}
		cut := m.RefreshReceipt
		if ref.InstanceID == v.Descriptor.Local.Device.Instance {
			cut = m.RefreshAck
		}
		if v.Statements[cut-1].Step == cut {
			// Existing v56 databases may have only the replacement pointer.
			// Once that generation has been archived, follow the newer refresh head.
			var archived bool
			if e = tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM refresh_archives WHERE instance_id=? AND wallet_id=? AND source_session=?)", ref.InstanceID, ref.WalletID, sid).Scan(&archived); e != nil {
				return m.Record{}, wallet.CreationMaterial{}, e
			}
			if !archived {
				host, err := sessionHost(c, tx, row.Record.Descriptor)
				if err != nil || host != ref.InstanceID || row.Record.Descriptor.Scope.WalletID != ref.WalletID || row.Record.Descriptor.Scope.Operation.Kind != m.Refresh {
					return m.Record{}, wallet.CreationMaterial{}, core.ErrScopeMismatch
				}
				return refreshGeneration(c, tx, host, row.Record, v)
			}
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return m.Record{}, wallet.CreationMaterial{}, e
	}
	return readActiveMPCBeforeReplacement(c, tx, ref)
}
func readActiveMPCBeforeReplacement(c context.Context, tx *sql.Tx, ref core.WalletRef) (m.Record, wallet.CreationMaterial, error) {
	var sid string
	e := tx.QueryRowContext(c, "SELECT session_id FROM refresh_active_heads WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&sid)
	if errors.Is(e, sql.ErrNoRows) {
		var retained bool
		if x := tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM refresh_archives WHERE instance_id=? AND wallet_id=?)", ref.InstanceID, ref.WalletID).Scan(&retained); x != nil {
			return m.Record{}, wallet.CreationMaterial{}, x
		}
		if retained {
			return m.Record{}, wallet.CreationMaterial{}, core.ErrWalletCreationUncertain
		}
		return readCreationMPC(c, tx, ref)
	}
	if e != nil {
		return m.Record{}, wallet.CreationMaterial{}, e
	}
	r, v, e := generation(c, tx, ref, sid)
	if e == nil {
		var superseded bool
		e = tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM refresh_archives WHERE instance_id=? AND wallet_id=? AND config_id=?)", ref.InstanceID, ref.WalletID, v.Config[:]).Scan(&superseded)
		if superseded {
			e = core.ErrWalletCreationUncertain
		}
	}
	return r, v, e
}
func (s *refreshRepo) Archived(ctx context.Context, ref core.WalletRef, query storage.ArchivedConfig) (r m.Record, mat wallet.CreationMaterial, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		id := query.Config
		var sid, to string
		e := tx.QueryRowContext(c, "SELECT source_session,superseded_by FROM refresh_archives WHERE instance_id=? AND wallet_id=? AND config_id=?", ref.InstanceID, ref.WalletID, id[:]).Scan(&sid, &to)
		if e != nil {
			return rowError(e)
		}
		v, e := readRefresh(c, tx, to)
		if e != nil {
			return e
		}
		intent, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
		if v.Grant.Body.Action == "mpc.recovery.replace" {
			var x rm.Transfer
			x, e = readReplacementIntent(c, tx, to)
			intent.Current = x.Freeze.Config
		}
		if e != nil || intent.Current != id || v.Statements[5].Step != 6 || v.Descriptor.Scope.WalletID != ref.WalletID {
			return core.ErrScopeMismatch
		}
		r, mat, e = generation(c, tx, ref, sid)
		if e == nil && mat.Config != id {
			return core.ErrScopeMismatch
		}
		return e
	})
	return
}
func checkLocalRefreshMaterial(c context.Context, tx *sql.Tx, v storage.RefreshOperation, st m.RefreshStatement, role core.NodeRole) error {
	var cfg, env, root, chain []byte
	id := v.Descriptor.Scope.SessionID
	e := tx.QueryRowContext(c, "SELECT config_id,envelope_hash,root_public,chain_hash FROM mpc_refresh_candidates WHERE session_id=? UNION ALL SELECT config_id,envelope_hash,root_public,chain_hash FROM replacement_candidates WHERE session_id=?", id, id).Scan(&cfg, &env, &root, &chain)
	if e != nil {
		return rowError(e)
	}
	if !bytes.Equal(cfg, st.Config[:]) || !bytes.Equal(env, st.Envelope[:]) || !bytes.Equal(root, st.Root[:]) || !bytes.Equal(chain, st.Chain[:]) {
		return core.ErrScopeMismatch
	}
	host := v.Descriptor.Local.Device.Instance
	if role == core.RolePolicy {
		host = v.Descriptor.Policy.Device.Instance
	}
	meta, e := readRecoveryMetadata(c, tx, core.WalletRef{InstanceID: host, WalletID: v.Descriptor.Scope.WalletID}, fmt.Sprintf("%x", st.Package[:]))
	if e != nil {
		return e
	}
	if meta.Placement.Commitment() != st.Placement {
		return core.ErrScopeMismatch
	}
	i := meta.Identity.MPC
	if i.Session != id || i.Config != st.Config || i.Role != role || i.Root != st.Root || i.Chain != st.Chain || i.KeyRef != v.Descriptor.Scope.KeyRef || i.Creation != v.Creation {
		return core.ErrScopeMismatch
	}
	return nil
}
func applyRefresh(c context.Context, tx *sql.Tx, v storage.RefreshOperation, st m.RefreshStatement) error {
	host, e := sessionHost(c, tx, v.Descriptor)
	if e != nil {
		return e
	}
	role := core.RoleLocal
	cut := m.RefreshAck
	idx := 0
	if host == v.Descriptor.Policy.Device.Instance {
		role = core.RolePolicy
		cut = m.RefreshReceipt
		idx = 1
	}
	sid := v.Descriptor.Scope.SessionID
	ref := core.WalletRef{InstanceID: host, WalletID: v.Descriptor.Scope.WalletID}
	if v.Grant.Body.Action == "mpc.recovery.replace" {
		if st.Step == cut {
			if role == core.RolePolicy {
				replacement, e := readReplacementIntent(c, tx, sid)
				if e != nil {
					return e
				}
				old, mat, e := readActiveMPCBeforeReplacement(c, tx, ref)
				if e != nil {
					return e
				}
				if mat.Config != replacement.Freeze.Config {
					return core.ErrScopeMismatch
				}
				_, e = tx.ExecContext(c, "INSERT INTO refresh_archives VALUES(?,?,?,?,?)", host, ref.WalletID, mat.Config[:], old.Descriptor.Scope.SessionID, sid)
				if e != nil {
					return insertError(e)
				}
			}
			if e := checkLocalRefreshMaterial(c, tx, v, v.Statements[idx], role); e != nil {
				return e
			}
		}
		if st.Step == m.RefreshDone {
			_, e = tx.ExecContext(c, "UPDATE device_replacements SET confirmed=1 WHERE session_id=?", sid)
			if e != nil {
				return e
			}
			_, e = tx.ExecContext(c, "UPDATE refresh_operations SET finished=1 WHERE session_id=?", sid)
			return e
		}
		return nil
	}
	if st.Step == cut {
		old, mat, e := readActiveMPC(c, tx, ref)
		if e != nil {
			return e
		}
		intent, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
		if e != nil || mat.Config != intent.Current || mat.Public.Root != st.Root || mat.Public.Chain != st.Chain || mat.Config == st.Config {
			return core.ErrVersionConflict
		}
		if e = checkLocalRefreshMaterial(c, tx, v, v.Statements[idx], role); e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO refresh_archives VALUES(?,?,?,?,?)", host, ref.WalletID, mat.Config[:], old.Descriptor.Scope.SessionID, sid)
		if e != nil {
			return insertError(e)
		}
		_, e = tx.ExecContext(c, "INSERT INTO refresh_active_heads VALUES(?,?,?) ON CONFLICT(instance_id,wallet_id) DO UPDATE SET session_id=excluded.session_id", host, ref.WalletID, sid)
		if e != nil {
			return e
		}
	}
	if st.Step == m.RefreshDone {
		_, mat, e := readActiveMPC(c, tx, ref)
		if e != nil || mat.Config != st.Config {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(c, "UPDATE mpc_sessions SET committed_refresh=? WHERE session_id=? AND state='UNKNOWN'", sid, sid)
		if e != nil {
			return e
		}
		r, e := tx.ExecContext(c, "UPDATE refresh_operations SET finished=1 WHERE session_id=? AND finished=0", sid)
		if e != nil {
			return e
		}
		return exactlyOne(r)
	}
	return nil
}
