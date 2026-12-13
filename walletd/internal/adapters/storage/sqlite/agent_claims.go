//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

// Check credential and signed policy records before reserving the Agent key.
// A key already bound to another wallet in this instance cannot be reused.
func claimAgentWallet(ctx context.Context, tx *sql.Tx, ref core.WalletRef, key identity.CredentialKey, established bool) error {
	if ref.Validate() != nil || key.Validate() != nil {
		return core.ErrInvalidArgument
	}
	var conflict bool
	e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM agent_credentials WHERE instance_id=? AND key_id=? AND wallet_id<>?)", ref.InstanceID, key.KeyID[:], ref.WalletID).Scan(&conflict)
	if e != nil {
		return e
	}
	if conflict {
		return core.ErrBindingConflict
	}
	rows, e := tx.QueryContext(ctx, "SELECT record_id FROM peer_records WHERE instance_id=? AND kind=? AND record_id<>?", ref.InstanceID, peering.PolicyRecord, ref.WalletID)
	if e != nil {
		return e
	}
	var wallets []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return e
		}
		wallets = append(wallets, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	codec, e := canonicalcbor.NewPolicyManifestCodec()
	if e != nil {
		return e
	}
	for _, w := range wallets {
		rec, e := readPeerRecord(ctx, tx, ref.InstanceID, peering.PolicyRecord, w)
		if e != nil {
			return e
		}
		var st struct{ Manifest []byte }
		if json.Unmarshal(rec.Body.Payload, &st) != nil {
			return core.ErrStorageFailure
		}
		m, e := codec.DecodeSignedManifest(st.Manifest)
		if e != nil {
			return e
		}
		if a := m.Manifest.Fields().Agent; a.Status == identity.CredentialActive && a.Key.KeyID == key.KeyID {
			return core.ErrBindingConflict
		}
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO agent_wallet_claims(instance_id,key_id,public_key,wallet_id) VALUES(?,?,?,?) ON CONFLICT(instance_id,key_id) DO NOTHING", ref.InstanceID, key.KeyID[:], key.PublicKey[:], ref.WalletID)
	if e != nil {
		return e
	}
	var w core.WalletID
	var pub []byte
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,public_key FROM agent_wallet_claims WHERE instance_id=? AND key_id=?", ref.InstanceID, key.KeyID[:]).Scan(&w, &pub)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ErrStorageFailure
	}
	if e != nil {
		return e
	}
	if !bytes.Equal(pub, key.PublicKey[:]) {
		return core.ErrInvalidArgument
	}
	if w != ref.WalletID {
		return core.ErrBindingConflict
	}
	if established {
		_, e = tx.ExecContext(ctx, "UPDATE agent_wallet_claims SET established=1 WHERE instance_id=? AND key_id=?", ref.InstanceID, key.KeyID[:])
		return e
	}
	return nil
}
func (r *identityRepository) ClaimAgentWallet(ctx context.Context, ref core.WalletRef, key identity.CredentialKey) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error { return claimAgentWallet(ctx, tx, ref, key, true) })
}

func (r *identityRepository) ReserveAgentWallet(ctx context.Context, ref core.WalletRef, key identity.CredentialKey, op core.OperationID, version core.StateVersion) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := claimAgentWallet(ctx, tx, ref, key, false); e != nil {
			return e
		}
		_, e := tx.ExecContext(ctx, "INSERT INTO agent_install_holds(instance_id,operation_id,key_id) VALUES(?,?,?)", ref.InstanceID, op, key.KeyID[:])
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO agent_install_versions VALUES(?,?,?)", ref.InstanceID, op, version)
		return e
	})
}
func (r *identityRepository) ReleaseAgentReservation(ctx context.Context, id core.InstanceID, op core.OperationID) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var key []byte
		e := tx.QueryRowContext(ctx, "DELETE FROM agent_install_holds WHERE instance_id=? AND operation_id=? RETURNING key_id", id, op).Scan(&key)
		if e != nil {
			return rowError(e)
		}
		_, e = tx.ExecContext(ctx, "DELETE FROM agent_wallet_claims WHERE instance_id=? AND key_id=? AND established=0 AND NOT EXISTS(SELECT 1 FROM agent_install_holds WHERE instance_id=? AND key_id=?)", id, key, id, key)
		return e
	})
}
