//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *configStore) StageRefresh(ctx context.Context, r m.Record, v storage.ConfigCandidate) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		d := r.Descriptor
		op := d.Scope.Operation
		row, e := readMPC(c, tx, d.Scope.SessionID)
		if e != nil {
			return e
		}
		if row.Record != r || r.State != m.Running || op.Kind != m.Refresh || v.Descriptor != r.DescriptorHash || !validCandidate(v) {
			return core.ErrInvalidTransition
		}
		host, e := sessionHost(c, tx, d)
		if e != nil {
			return e
		}
		source, active, e := readActiveMPC(c, tx, core.WalletRef{InstanceID: host, WalletID: d.Scope.WalletID})
		if e != nil {
			return e
		}
		if source.Descriptor.Scope.KeyRef != d.Scope.KeyRef || hex.EncodeToString(active.Config[:]) != op.OldActiveConfigID || v.ConfigID == active.Config || v.RootPublic != active.Public.Root || v.ChainHash != active.Public.Chain {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(c, "INSERT INTO mpc_refresh_candidates(session_id,instance_id,wallet_id,key_ref,refresh_id,descriptor_hash,old_config_id,config_id,root_public,chain_hash,envelope_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)", d.Scope.SessionID, host, d.Scope.WalletID, d.Scope.KeyRef, op.RefreshSessionID, v.Descriptor[:], active.Config[:], v.ConfigID[:], v.RootPublic[:], v.ChainHash[:], v.EnvelopeHash[:])
		return insertError(e)
	})
}
