//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func committedMaterial(ctx context.Context, tx *sql.Tx, r m.Record) (wm.CreationMaterial, error) {
	var v wm.CreationStatement
	host, e := sessionHost(ctx, tx, r.Descriptor)
	if e != nil {
		return v.Material, e
	}
	record, e := readPeerRecord(ctx, tx, host, peering.CreationRecord, r.Descriptor.Scope.Operation.WalletCreationID)
	if e != nil {
		return v.Material, e
	}
	if record.Body.State != "CREATE_COMMITTED" || json.Unmarshal(record.Body.Payload, &v) != nil || v.SessionID != r.Descriptor.Scope.SessionID || v.Descriptor != r.DescriptorHash {
		return wm.CreationMaterial{}, core.ErrScopeMismatch
	}
	return v.Material, nil
}
func (s *configStore) Activate(ctx context.Context, r m.Record, v wm.CreationMaterial) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		saved, e := committedMaterial(c, tx, r)
		if e != nil || saved != v {
			return core.ErrWalletCreationUncertain
		}
		sid := r.Descriptor.Scope.SessionID
		result, e := tx.ExecContext(c, `INSERT INTO mpc_active_configs(instance_id,wallet_id,session_id,config_id)
 SELECT c.instance_id,o.wallet_id,c.session_id,c.config_id FROM mpc_config_candidates c JOIN mpc_creation_slots t USING(instance_id,task_id)
 JOIN mpc_root_owners o ON o.instance_id=t.instance_id AND o.wallet_id=t.wallet_id AND o.root_public=c.root_public AND o.chain_hash=c.chain_hash
 JOIN mpc_config_backups b USING(session_id) WHERE c.session_id=? AND c.descriptor_hash=? AND c.config_id=? AND c.root_public=? AND c.chain_hash=? AND b.package_hash=? AND b.verified=1`,
			sid, r.DescriptorHash[:], v.Config[:], v.Public.Root[:], v.Public.Chain[:], v.Backup[:])
		if e != nil {
			return insertError(e)
		}
		if e = exactlyOne(result); e != nil {
			return e
		}
		if r.State == m.Unknown {
			result, e = tx.ExecContext(c, "UPDATE mpc_sessions SET committed_creation=? WHERE session_id=? AND version=? AND state='UNKNOWN' AND retirement_id IS NULL AND committed_creation IS NULL", sid, sid, r.Version)
			if e != nil {
				return e
			}
			return exactlyOne(result)
		}
		return nil
	})
}

// Revalidate historical proof whenever a resolved UNKNOWN would otherwise allow
// a fresh session. The recovery marker alone cannot release a wallet's slot.
func checkCommittedSlots(c context.Context, tx *sql.Tx, scope m.Scope) error {
	rows, e := tx.QueryContext(c, `SELECT s.session_id,a.config_id FROM mpc_sessions s LEFT JOIN mpc_active_configs a ON a.session_id=s.committed_creation
 WHERE s.committed_creation IS NOT NULL AND (s.wallet_id=? OR s.key_ref=?)`, scope.WalletID, scope.KeyRef)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		var id []byte
		if e = rows.Scan(&sid, &id); e != nil {
			return e
		}
		old, e := readMPCRow(c, tx, sid)
		if e != nil {
			return e
		}
		v, e := committedMaterial(c, tx, old.Record)
		if e != nil || !bytes.Equal(v.Config[:], id) {
			return core.ErrWalletCreationUncertain
		}
	}
	return rows.Err()
}

func (s *configStore) Active(ctx context.Context, ref core.WalletRef) (wm.CreationMaterial, error) {
	_, v, err := s.ActiveSource(ctx, ref)
	return v, err
}

type verifiedGeneration struct {
	wallet   core.WalletRef
	record   m.Record
	material wm.CreationMaterial
}

func (s *configStore) ActiveSource(ctx context.Context, ref core.WalletRef) (record m.Record, out wm.CreationMaterial, err error) {
	err = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		reads := peerReads(c)
		if reads != nil && reads.active != nil && reads.active.wallet == ref {
			record, out = reads.active.record, reads.active.material
			return nil
		}
		var e error
		record, out, e = readActiveMPC(c, tx, ref)
		if e == nil && reads != nil {
			reads.active = &verifiedGeneration{wallet: ref, record: record, material: out}
		}
		return e
	})
	return
}
func readCreationMPC(c context.Context, tx *sql.Tx, ref core.WalletRef) (m.Record, wm.CreationMaterial, error) {
	var sid string
	var id []byte
	e := tx.QueryRowContext(c, "SELECT session_id,config_id FROM mpc_active_configs WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&sid, &id)
	if e != nil {
		return m.Record{}, wm.CreationMaterial{}, rowError(e)
	}
	old, e := readMPCRow(c, tx, sid)
	if e != nil {
		return m.Record{}, wm.CreationMaterial{}, e
	}
	if old.Record.Descriptor.Scope.WalletID != ref.WalletID {
		return m.Record{}, wm.CreationMaterial{}, core.ErrScopeMismatch
	}
	v, e := committedMaterial(c, tx, old.Record)
	if e != nil || !bytes.Equal(v.Config[:], id) {
		return m.Record{}, wm.CreationMaterial{}, core.ErrWalletCreationUncertain
	}
	return old.Record, v, nil
}
