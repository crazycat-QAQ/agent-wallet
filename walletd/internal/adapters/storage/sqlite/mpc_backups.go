//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *configStore) StoreBackup(ctx context.Context, sid string, p wm.ConfigBackup) error {
	if !m.ValidSessionID(sid) || p.Size() == 0 {
		return core.ErrInvalidArgument
	}
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		h := p.Hash()
		_, e := tx.ExecContext(c, "INSERT INTO mpc_config_backups(session_id,package,package_hash) VALUES(?,?,?) ON CONFLICT(session_id) DO NOTHING", sid, p.Bytes(), h[:])
		return e
	})
}
func (s *configStore) Backup(ctx context.Context, sid string) (out storage.ConfigBackupRecord, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var raw, hash, signed []byte
		var verified bool
		e := tx.QueryRowContext(c, "SELECT b.package,b.package_hash,b.verified,a.proof FROM mpc_config_backups b LEFT JOIN mpc_backup_attestations a USING(session_id) WHERE b.session_id=?", sid).Scan(&raw, &hash, &verified, &signed)
		if e != nil {
			return rowError(e)
		}
		p, e := wm.NewConfigBackup(raw)
		v := p.Hash()
		if e != nil || !bytes.Equal(v[:], hash) {
			return core.ErrRecoveryPackageInvalid
		}
		var fileTime identity.MessageTime
		if signed != nil {
			codec, e := canonical.New()
			if e != nil {
				return e
			}
			proof, e := codec.DecodeSignedPeerEnvelope(signed)
			if e != nil || !verified || verifyBackupProof(c, tx, sid, v, proof) != nil {
				return core.ErrRecoveryPackageInvalid
			}
			if proof.Message.Header.BodyType == "mpc.backup.destinations.v1" || proof.Message.Header.BodyType == "mpc.backup.file-verified.v1" {
				fileTime = proof.Message.Replay.IssuedAt
			}
		}
		out = storage.ConfigBackupRecord{FileVerifiedAt: fileTime, Package: p, Verified: verified, Attested: signed != nil}
		return nil
	})
	return
}
func (s *configStore) MarkBackupVerified(ctx context.Context, sid string, packet wm.ConfigBackup, proof identity.SignedPeerEnvelope) error {
	h := packet.Hash()
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		return mpcAtomic(c, tx, func() error {
			if proof.Message.Header.BodyType != "mpc.backup.destinations.v1" && proof.Message.Header.BodyType != "mpc.backup.file-verified.v1" {
				return core.ErrRecoveryPackageInvalid
			}
			if e := verifyBackupProof(c, tx, sid, h, proof); e != nil {
				return e
			}
			codec, e := canonical.New()
			if e != nil {
				return e
			}
			raw, e := codec.EncodeSignedPeerEnvelope(proof)
			if e != nil {
				return e
			}
			res, e := tx.ExecContext(c, "UPDATE mpc_config_backups SET verified=1 WHERE session_id=? AND package_hash=?", sid, h[:])
			if e != nil {
				return e
			}
			if e = exactlyOne(res); e != nil {
				return e
			}
			_, e = tx.ExecContext(c, "INSERT INTO mpc_backup_attestations(session_id,proof) VALUES(?,?) ON CONFLICT(session_id) DO UPDATE SET proof=excluded.proof", sid, raw)
			return insertError(e)
		})
	})
}
