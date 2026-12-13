//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type configStore struct{ scope *transactionScope }

func (t *transactionPorts) MPCConfigs() storage.MPCConfigStore { return &configStore{t.scope} }
func configOwner(ctx context.Context, tx *sql.Tx, ref core.WalletRef, id core.OperationID) error {
	var existing core.OperationID
	err := tx.QueryRowContext(ctx, "SELECT task_id FROM mpc_creation_slots WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&existing)
	if err != nil {
		return rowError(err)
	}
	if id != existing {
		return core.ErrScopeMismatch
	}
	return nil
}
func (s *configStore) Owns(ctx context.Context, ref core.WalletRef, id core.OperationID) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error { return configOwner(c, tx, ref, id) })
}
func (s *configStore) Reserve(ctx context.Context, ref core.WalletRef, id core.OperationID, at time.Time) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		row, e := readTask(c, tx, ref.InstanceID, id)
		if e != nil {
			return e
		}
		if !core.ValidTime(at) || !row.Task.Protected() || row.Task.Wallet.WalletID != ref.WalletID || row.Phase != p.TaskWalletConfirmed || row.SessionID == "" {
			return core.ErrAuthorizationDenied
		}
		e = configOwner(c, tx, ref, id)
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		// Only an empty wallet bound for initial creation can leave RECOVERY_LOCKED.
		// Re-pairing a previously materialized wallet must never allocate a new root.
		result, e := tx.ExecContext(c, `UPDATE wallet_metadata SET state='CREATE_PENDING', state_version=state_version+1,updated_at=?
 WHERE instance_id=? AND wallet_id=? AND mode='mpc_2of2' AND state='RECOVERY_LOCKED'
 AND NOT EXISTS(SELECT 1 FROM wallet_key_envelopes WHERE instance_id=? AND wallet_id=?)
 AND NOT EXISTS(SELECT 1 FROM encrypted_secret_blobs WHERE instance_id=? AND wallet_id=?)
 AND NOT EXISTS(SELECT 1 FROM mpc_sessions s WHERE s.instance_id=wallet_metadata.instance_id AND s.wallet_id=wallet_metadata.wallet_id
 AND (s.state='COMPLETED' OR EXISTS(SELECT 1 FROM mpc_execution_starts used WHERE used.session_id=s.session_id)))
 AND NOT EXISTS(SELECT 1 FROM peer_records r JOIN owner_wallet_tasks t ON t.instance_id=r.instance_id AND t.task_id=r.record_id
 WHERE r.kind='TASK_CREATION' AND t.instance_id=wallet_metadata.instance_id AND t.wallet_id=wallet_metadata.wallet_id)`, at.UTC().Format(businessTimeLayout), ref.InstanceID, ref.WalletID, ref.InstanceID, ref.WalletID, ref.InstanceID, ref.WalletID)
		if e != nil {
			return e
		}
		if e = exactlyOne(result); e != nil {
			return core.ErrInvalidTransition
		}
		_, e = tx.ExecContext(c, "INSERT INTO mpc_creation_slots(instance_id,wallet_id,task_id) VALUES(?,?,?)", ref.InstanceID, ref.WalletID, id)
		return insertError(e)
	})
}
func (s *configStore) Stage(ctx context.Context, r m.Record, v storage.ConfigCandidate) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		old, e := readMPC(c, tx, r.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if old.Record != r || r.State != m.Running || r.Descriptor.Scope.Operation.Kind != m.Keygen || v.Descriptor != r.DescriptorHash || !validCandidate(v) {
			return core.ErrInvalidTransition
		}
		d := r.Descriptor
		host, e := sessionHost(c, tx, d)
		if e != nil {
			return e
		}
		id := core.OperationID(d.Scope.Operation.WalletCreationID)
		if e = configOwner(c, tx, core.WalletRef{InstanceID: host, WalletID: d.Scope.WalletID}, id); e != nil {
			return e
		}
		result, e := tx.ExecContext(c, `INSERT INTO mpc_config_candidates(session_id,instance_id,task_id,descriptor_hash,config_id,root_public,chain_hash,envelope_hash)
 SELECT ?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM mpc_execution_starts WHERE session_id=?)`, d.Scope.SessionID, host, id, v.Descriptor[:], v.ConfigID[:], v.RootPublic[:], v.ChainHash[:], v.EnvelopeHash[:], d.Scope.SessionID)
		if e != nil {
			return insertError(e)
		}
		if e = exactlyOne(result); e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO owner_task_events(instance_id,task_id,phase) VALUES(?,?,?)", host, id, "CREATE_CANDIDATE")
		return e
	})
}
func validCandidate(v storage.ConfigCandidate) bool {
	var z identity.MessageDigest
	return v.Descriptor != z && v.ConfigID != z && v.ChainHash != z && v.EnvelopeHash != z && (v.RootPublic[0] == 2 || v.RootPublic[0] == 3)
}
func (s *configStore) Candidate(ctx context.Context, sid string) (out storage.ConfigCandidate, err error) {
	return s.candidate(ctx, sid, "mpc_config_candidates")
}
func (s *configStore) RefreshCandidate(ctx context.Context, sid string) (storage.ConfigCandidate, error) {
	v, e := s.candidate(ctx, sid, "mpc_refresh_candidates")
	if errors.Is(e, core.ErrNotFound) {
		return s.candidate(ctx, sid, "replacement_candidates")
	}
	return v, e
}
func (s *configStore) candidate(ctx context.Context, sid, table string) (out storage.ConfigCandidate, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var d, id, root, chain, envelope []byte
		e := tx.QueryRowContext(c, "SELECT descriptor_hash,config_id,root_public,chain_hash,envelope_hash FROM "+table+" WHERE session_id=?", sid).Scan(&d, &id, &root, &chain, &envelope)
		if e != nil {
			return rowError(e)
		}
		if len(d) != 32 || len(id) != 32 || len(root) != 33 || len(chain) != 32 || len(envelope) != 32 {
			return core.ErrStorageFailure
		}
		v := storage.ConfigCandidate{Descriptor: identity.MessageDigest(d), ConfigID: identity.MessageDigest(id), RootPublic: [33]byte(root), ChainHash: identity.MessageDigest(chain), EnvelopeHash: identity.MessageDigest(envelope)}
		if !validCandidate(v) {
			return core.ErrStorageFailure
		}
		out = v
		return nil
	})
	return
}
