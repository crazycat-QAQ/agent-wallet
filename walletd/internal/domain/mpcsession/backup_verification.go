package mpcsession

import (
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Permanent local evidence of successful round-trip restoration. This
// statement cannot be used as a start grant or as a bilateral CREATE_READY.
func BackupVerification(r Record, role core.NodeRole, config, envelope, packet identity.MessageDigest, at identity.MessageTime) (identity.PeerEnvelope, error) {
	return backupVerification(r, role, config, envelope, packet, at, "mpc.backup.verified.v1", "agent-wallet/mpc-backup-verified/v1")
}

// FileBackupVerification authenticates successful decryption of the package read from RecoveryStore.
func FileBackupVerification(r Record, role core.NodeRole, config, envelope, packet identity.MessageDigest, at identity.MessageTime) (identity.PeerEnvelope, error) {
	return backupVerification(r, role, config, envelope, packet, at, "mpc.backup.file-verified.v1", "agent-wallet/mpc-backup-file-verified/v1")
}
func backupVerification(r Record, role core.NodeRole, config, envelope, packet identity.MessageDigest, at identity.MessageTime, kind identity.BodyType, domain string) (identity.PeerEnvelope, error) {
	var z identity.MessageDigest
	if !role.Valid() || r.Descriptor.Scope.Operation.Kind != Keygen || r.State != Running && r.State != Unknown && r.State != Completed || config == z || envelope == z || packet == z || at < r.Descriptor.CreatedAt || at > identity.MaxMessageTime-MaxSessionLifetimeMillis {
		return identity.PeerEnvelope{}, core.ErrInvalidArgument
	}
	msg, e := HandshakeMessage(r, role == core.RolePolicy)
	if e != nil {
		return msg, e
	}
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	h.Write(r.DescriptorHash[:])
	h.Write(config[:])
	h.Write(envelope[:])
	h.Write(packet[:])
	msg.Header.BodyType = kind
	msg.Header.BodyHash = identity.MessageDigest(h.Sum(nil))
	msg.Replay.MessageID = "backup-" + r.Descriptor.Scope.SessionID
	msg.Request.IdempotencyKey = msg.Replay.MessageID
	msg.Replay.IssuedAt = at
	msg.Replay.Expiry = at + MaxSessionLifetimeMillis
	return msg, msg.Validate()
}

func WithBackupPlacement(m identity.PeerEnvelope, p identity.MessageDigest) identity.PeerEnvelope {
	h := sha256.New()
	h.Write([]byte("walletd/verified-backup-destinations/v1\x00"))
	h.Write(m.Header.BodyHash[:])
	h.Write(p[:])
	copy(m.Header.BodyHash[:], h.Sum(nil))
	m.Header.BodyType = "mpc.backup.destinations.v1"
	return m
}
