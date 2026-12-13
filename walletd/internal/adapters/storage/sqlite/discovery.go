//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func (r *identityRepository) DiscoveryKey(c context.Context, instance core.InstanceID, lookup identity.AgentKeyLookup) (key identity.CredentialKey, err error) {
	id := lookup.KeyID
	err = r.scope.use(c, func(c context.Context, tx *sql.Tx) error {
		var pub []byte
		e := tx.QueryRowContext(c, `SELECT public_key FROM agent_wallet_claims WHERE instance_id=?1 AND key_id=?2
 UNION ALL SELECT public_key FROM agent_credentials WHERE instance_id=?1 AND key_id=?2
 UNION ALL SELECT public_key FROM discovery_legacy_heads WHERE instance_id=?1 AND key_id=?2 LIMIT 1`, instance, id[:]).Scan(&pub)
		if errors.Is(e, sql.ErrNoRows) {
			var raw []byte
			e = tx.QueryRowContext(c, "SELECT body FROM agent_binding_drafts WHERE instance_id=? AND key_id=? LIMIT 1", instance, id[:]).Scan(&raw)
			if e != nil {
				return rowError(e)
			}
			codec, e := canonicalcbor.NewManagementCodec()
			if e != nil {
				return e
			}
			q, e := codec.DecodeBindingApplication(raw, true)
			if e != nil {
				return e
			}
			pub = q.Public
		} else if e != nil {
			return e
		}
		if len(pub) != len(key.PublicKey) {
			return core.ErrStorageFailure
		}
		copy(key.PublicKey[:], pub)
		key.KeyID = id
		if key.Validate() != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
func (r *identityRepository) DiscoveryWallets(c context.Context, instance core.InstanceID, lookup identity.AgentKeyLookup) (wallets []core.WalletID, err error) {
	id := lookup.KeyID
	err = r.scope.use(c, func(c context.Context, tx *sql.Tx) error {
		rows, e := tx.QueryContext(c, `SELECT wallet_id FROM agent_wallet_claims WHERE instance_id=?1 AND key_id=?2
 UNION SELECT wallet_id FROM agent_credentials WHERE instance_id=?1 AND key_id=?2 AND status='ACTIVE'
 UNION SELECT wallet_id FROM discovery_legacy_heads WHERE instance_id=?1 AND key_id=?2`, instance, id[:])
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var w core.WalletID
			if e = rows.Scan(&w); e != nil {
				return e
			}
			wallets = append(wallets, w)
		}
		return rows.Err()
	})
	return
}

func (r *identityRepository) ReservedPolicyVersion(c context.Context, ref core.WalletRef) (v core.StateVersion, err error) {
	err = r.scope.use(c, func(c context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(c, `SELECT coalesce(max(v.policy_version),0) FROM agent_install_versions v JOIN agent_install_holds h USING(instance_id,operation_id) JOIN agent_wallet_claims a USING(instance_id,key_id) WHERE a.instance_id=? AND a.wallet_id=?`, ref.InstanceID, ref.WalletID).Scan(&v)
	})
	return
}
