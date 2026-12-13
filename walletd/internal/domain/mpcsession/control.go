package mpcsession

import (
	"crypto/sha256"
	"encoding/binary"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type ControlKind string

const StopOpening ControlKind = "mpc.opening.stop.v1"

// A signed stop refers to one unstarted Keygen and one nominated successor.
type Control struct {
	Kind           ControlKind
	Hash           identity.MessageDigest
	Generation     uint64
	Issued, Expiry identity.MessageTime
}

func (c Control) Message(r Record, role core.NodeRole) (identity.PeerEnvelope, error) {
	if r.Validate() != nil || !role.Valid() || c.Hash == (identity.MessageDigest{}) || c.Issued == 0 || c.Expiry <= c.Issued || c.Expiry > identity.MaxMessageTime || c.Expiry-c.Issued > MaxSessionLifetimeMillis {
		return identity.PeerEnvelope{}, core.ErrInvalidArgument
	}
	if c.Kind != StopOpening || r.State != Unknown || c.Generation != 1 || r.Descriptor.Scope.Operation.Kind != Keygen {
		return identity.PeerEnvelope{}, core.ErrInvalidTransition
	}
	msg, e := HandshakeMessage(r, role == core.RolePolicy)
	if e != nil {
		return identity.PeerEnvelope{}, e
	}
	hash := sha256.New()
	hash.Write([]byte("agent-wallet/mpc-control/v1\x00"))
	hash.Write([]byte(c.Kind))
	hash.Write([]byte{0})
	hash.Write(r.DescriptorHash[:])
	hash.Write(c.Hash[:])
	hash.Write(binary.BigEndian.AppendUint64(nil, c.Generation))
	msg.Header.BodyType = identity.BodyType(c.Kind)
	msg.Header.BodyHash = identity.MessageDigest(hash.Sum(nil))
	msg.Replay.IssuedAt, msg.Replay.Expiry, msg.Replay.Sequence = c.Issued, c.Expiry, c.Generation
	msg.Replay.MessageID = string(c.Kind) + "-" + r.Descriptor.Scope.SessionID
	msg.Request.IdempotencyKey = msg.Replay.MessageID
	return msg, msg.Validate()
}
func ValidateSuccessor(old, next Descriptor) error {
	if old.Validate() != nil || next.Validate() != nil || old.Scope.Operation.Kind != Keygen || old.Scope.SessionID == next.Scope.SessionID || next.CreatedAt < old.CreatedAt {
		return core.ErrInvalidArgument
	}
	equivalent := next
	equivalent.Scope.SessionID = old.Scope.SessionID
	equivalent.CreatedAt, equivalent.ExpiresAt = old.CreatedAt, old.ExpiresAt
	if equivalent != old {
		return core.ErrScopeMismatch
	}
	return nil
}
