//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
)

func verifyBackupProof(c context.Context, tx *sql.Tx, sid string, packet identity.MessageDigest, proof identity.SignedPeerEnvelope) error {
	var config, encrypted []byte
	var host core.InstanceID
	if e := tx.QueryRowContext(c, "SELECT instance_id,config_id,envelope_hash FROM mpc_config_candidates WHERE session_id=?", sid).Scan(&host, &config, &encrypted); e != nil {
		return rowError(e)
	}
	if len(config) != 32 || len(encrypted) != 32 {
		return core.ErrStorageFailure
	}
	old, e := readMPCRow(c, tx, sid)
	if e != nil {
		return e
	}
	party := old.Record.Descriptor.Local.Device
	if host == old.Record.Descriptor.Policy.Device.Instance {
		party = old.Record.Descriptor.Policy.Device
	}
	build := m.BackupVerification
	if proof.Message.Header.BodyType == "mpc.backup.destinations.v1" || proof.Message.Header.BodyType == "mpc.backup.file-verified.v1" {
		build = m.FileBackupVerification
	}
	expected, e := build(old.Record, party.Role, identity.MessageDigest(config), identity.MessageDigest(encrypted), packet, proof.Message.Replay.IssuedAt)
	if proof.Message.Header.BodyType == "mpc.backup.destinations.v1" {
		meta, x := readRecoveryMetadata(c, tx, core.WalletRef{InstanceID: host, WalletID: old.Record.Descriptor.Scope.WalletID}, hex.EncodeToString(packet[:]))
		if x != nil || meta.Placement.Profile == "" {
			return core.ErrRecoveryPackageInvalid
		}
		expected = m.WithBackupPlacement(expected, meta.Placement.Commitment())
	}
	if e != nil || host != party.Instance || proof.Message != expected {
		return core.ErrRecoveryPackageInvalid
	}
	codec, e := canonical.New()
	if e != nil {
		return e
	}
	sig, e := crypt.New(codec)
	if e != nil {
		return e
	}
	return sig.VerifyPeerEnvelope(c, party.Key.PublicKey, proof)
}
