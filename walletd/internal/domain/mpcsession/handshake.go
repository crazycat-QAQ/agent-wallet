package mpcsession

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// The existing Device envelope signs a fixed, directional commitment. The
// permanent SessionID and one-way CREATED CAS make each opening single-use.
func HandshakeMessage(r Record, ack bool) (identity.PeerEnvelope, error) {
	if r.Validate() != nil {
		return identity.PeerEnvelope{}, core.ErrInvalidArgument
	}
	d := r.Descriptor
	from, to := d.Local.Device, d.Policy.Device
	kind := identity.BodyType("mpc.session.open.v1")
	label := "open-"
	if ack {
		from, to = to, from
		kind = "mpc.session.ack.v1"
		label = "ack-"
	}
	id := d.Scope.SessionID
	msg := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: to.Instance, WalletID: d.Scope.WalletID}, Environment: d.Scope.Environment, Algorithm: identity.AlgorithmEd25519, KeyID: from.Key.KeyID, CredentialVersion: core.StateVersion(from.CredentialVersion), BodyType: kind, BodyHash: r.DescriptorHash}, SenderInstanceID: from.Instance, SenderDeviceID: from.DeviceID, SenderRole: from.Role, Replay: identity.SessionReplay{MessageID: label + id, SessionID: id, Sequence: 1, IssuedAt: d.CreatedAt, Expiry: d.ExpiresAt}, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: label + id}}
	return msg, msg.Validate()
}
