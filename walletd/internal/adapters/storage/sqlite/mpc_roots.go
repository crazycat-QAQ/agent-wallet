//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Local HD has its own permanent root index. Check
// both indexes under the same SQLite writer transaction, in either creation order.
func checkLocalHDRoot(ctx context.Context, tx *sql.Tx, host core.InstanceID, root [33]byte, chain identity.MessageDigest) error {
	rows, e := tx.QueryContext(ctx, "SELECT chain_code FROM local_hd_roots WHERE instance_id=? AND curve='secp256k1' AND public_key=?", host, root[:])
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&raw); e != nil {
			return e
		}
		if len(raw) != 32 {
			return core.ErrStorageFailure
		}
		if sha256.Sum256(raw) == chain {
			return core.ErrAlreadyExists
		}
	}
	return rows.Err()
}
func checkMPCRoot(ctx context.Context, tx *sql.Tx, host core.InstanceID, root [33]byte, chain [32]byte) error {
	var found bool
	if e := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mpc_root_owners WHERE instance_id=? AND root_public=? AND chain_hash=?)", host, root[:], chain[:]).Scan(&found); e != nil {
		return e
	}
	if found {
		return core.ErrAlreadyExists
	}
	return checkReplacementRoot(ctx, tx, host, root, chain)
}
func (s *configStore) ClaimRoot(ctx context.Context, r m.Record, v storage.ConfigCandidate) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		host, e := sessionHost(c, tx, r.Descriptor)
		if e != nil {
			return e
		}
		ref := core.WalletRef{InstanceID: host, WalletID: r.Descriptor.Scope.WalletID}
		if e = configOwner(c, tx, ref, core.OperationID(r.Descriptor.Scope.Operation.WalletCreationID)); e != nil {
			return e
		}
		if r.DescriptorHash != v.Descriptor || !validCandidate(v) {
			return core.ErrScopeMismatch
		}
		if e = checkLocalHDRoot(c, tx, host, v.RootPublic, v.ChainHash); e != nil {
			return e
		}
		if e = checkReplacementRoot(c, tx, host, v.RootPublic, v.ChainHash); e != nil {
			return e
		}
		result, e := tx.ExecContext(c, `INSERT INTO mpc_root_owners(instance_id,wallet_id,root_public,chain_hash)
 SELECT instance_id,?,root_public,chain_hash FROM mpc_config_candidates WHERE instance_id=? AND session_id=? AND descriptor_hash=? AND config_id=? AND root_public=? AND chain_hash=?
 ON CONFLICT(instance_id,wallet_id) DO UPDATE SET wallet_id=excluded.wallet_id WHERE root_public=excluded.root_public AND chain_hash=excluded.chain_hash`,
			ref.WalletID, host, r.Descriptor.Scope.SessionID, v.Descriptor[:], v.ConfigID[:], v.RootPublic[:], v.ChainHash[:])
		if e != nil {
			return insertError(e)
		}
		return exactlyOne(result)
	})
}

func checkReplacementRoot(c context.Context, tx *sql.Tx, host core.InstanceID, root [33]byte, chain [32]byte) error {
	var found bool
	if e := tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM replacement_root_owners WHERE instance_id=? AND root_public=? AND chain_hash=?)", host, root[:], chain[:]).Scan(&found); e != nil {
		return e
	}
	if found {
		return core.ErrAlreadyExists
	}
	return nil
}
