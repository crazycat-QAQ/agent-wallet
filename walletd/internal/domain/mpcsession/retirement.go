package mpcsession

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// This historical attestation may only be issued by the creation workflow
// AFTER durably isolating this execution, excluding any pending commit and
// disposing of its candidates. It is distinct from an unstarted opening stop.
func KeygenRetirementMessage(old Record, role core.NodeRole, proposal identity.MessageDigest, at identity.MessageTime) (identity.PeerEnvelope, error) {
	if proposal == (identity.MessageDigest{}) || !role.Valid() || old.Descriptor.Scope.Operation.Kind != Keygen || (old.State != Unknown && old.State != Aborted) || at < old.Descriptor.CreatedAt || at > identity.MaxMessageTime-MaxSessionLifetimeMillis {
		return identity.PeerEnvelope{}, core.ErrInvalidTransition
	}
	msg, e := HandshakeMessage(old, role == core.RolePolicy)
	if e != nil {
		return identity.PeerEnvelope{}, e
	}
	msg.Header.BodyType = "mpc.keygen.retired-no-result.v1"
	msg.Header.BodyHash = proposal
	msg.Replay.MessageID = "retired-" + old.Descriptor.Scope.SessionID
	msg.Request.IdempotencyKey = msg.Replay.MessageID
	msg.Replay.IssuedAt, msg.Replay.Expiry = at, at+MaxSessionLifetimeMillis
	return msg, msg.Validate()
}

func CheckKeygenRetirement(old Record, role core.NodeRole, proof identity.SignedPeerEnvelope, proposal identity.MessageDigest, asOf identity.MessageTime) error {
	at := proof.Message.Replay.IssuedAt
	expected, e := KeygenRetirementMessage(old, role, proposal, at)
	if e != nil || at > asOf || proof.Message != expected {
		return core.ErrAuthenticationFailed
	}
	return nil
}
