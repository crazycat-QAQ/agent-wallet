// Package pairing defines public, untrusted device trust declarations. Shape
// validation does not verify a signature, establish TLS trust or activate access.
package pairing

import (
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"strings"
)

const AuthorizationDomain = "agent-wallet/pairing-authorization/v1"
const SessionDomain = "agent-wallet/pairing-session/v1"
const InstanceBindingDomain = "agent-wallet/instance-peer-binding/v1"
const WalletBindingDomain = "agent-wallet/wallet-peer-binding/v1"
const ProtocolCMP = "mpc/taurus-cmp/v1"
const MaxPairingLifetimeMillis = uint64(5 * 60 * 1000)
const MaxPairingAttempts = uint64(5)

type Device struct {
	Instance          core.InstanceID
	DeviceID          string
	Role              core.NodeRole
	Key               identity.CredentialKey
	CredentialVersion identity.CredentialVersion
}

func (d Device) Validate() error {
	if !d.Instance.Valid() || !core.ValidToken(d.DeviceID, core.MaxIdentifierBytes) || !d.Role.Valid() || d.Key.Validate() != nil || !d.CredentialVersion.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type Devices struct{ Local, Policy Device }

func (d Devices) Validate() error {
	if d.Local.Validate() != nil || d.Policy.Validate() != nil || d.Local.Role != core.RoleLocal || d.Policy.Role != core.RolePolicy || d.Local.Instance == d.Policy.Instance || d.Local.Key.KeyID == d.Policy.Key.KeyID {
		return core.ErrInvalidArgument
	}
	return nil
}
func validID(id string) bool {
	if len(id) != 64 || strings.ToLower(id) != id {
		return false
	}
	raw, e := hex.DecodeString(id)
	if e != nil {
		return false
	}
	for _, v := range raw {
		if v != 0 {
			return true
		}
	}
	return false
}
func window(issued, expires identity.MessageTime) bool {
	return issued > 0 && expires > issued && expires <= identity.MaxMessageTime
}
func version(v core.StateVersion, previous identity.MessageDigest) bool {
	return v > 0 && uint64(v) <= core.MaxVersion && (v == 1) == (previous == identity.MessageDigest{})
}

type Authorization struct {
	Environment         string
	PairingID           string
	Devices             Devices
	IssuedAt, ExpiresAt identity.MessageTime
}

func (a Authorization) Validate() error {
	if !core.ValidToken(a.Environment, core.MaxEnvironmentBytes) || !validID(a.PairingID) || a.Devices.Validate() != nil || !window(a.IssuedAt, a.ExpiresAt) || uint64(a.ExpiresAt-a.IssuedAt) > MaxPairingLifetimeMillis {
		return core.ErrInvalidArgument
	}
	return nil
}

// The owner-approved device identity is stable across certificate renewals.
// Certificate metadata and possession/pinning verification belong to steps 5–7.
type InstancePeerBinding struct {
	Environment       string
	PairingID         string
	Devices           Devices
	AuthorizationHash identity.MessageDigest
	Version           core.StateVersion
	PreviousHash      identity.MessageDigest
}

func (b InstancePeerBinding) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !validID(b.PairingID) || b.Devices.Validate() != nil || b.AuthorizationHash == (identity.MessageDigest{}) || !version(b.Version, b.PreviousHash) {
		return core.ErrInvalidArgument
	}
	return nil
}

// WalletID is the shared logical wallet identity; the two instance IDs are
// carried independently. Threshold is the CMP API value: 1 means two signers.
type WalletPeerBinding struct {
	Environment                 string
	WalletID                    core.WalletID
	KeyRef                      string
	InstanceBindingHash         identity.MessageDigest
	Devices                     Devices
	LocalPartyID, PolicyPartyID string
	ParticipantSet              [2]string // canonical ascending order; roles map above
	ProtocolID                  string
	Threshold                   uint64
	Version                     core.StateVersion
	PreviousHash                identity.MessageDigest
	IssuedAt, ExpiresAt         identity.MessageTime
}

func (b WalletPeerBinding) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !b.WalletID.Valid() || !core.ValidToken(b.KeyRef, core.MaxIdentifierBytes) || b.InstanceBindingHash == (identity.MessageDigest{}) || b.Devices.Validate() != nil || !core.ValidToken(b.LocalPartyID, core.MaxIdentifierBytes) || !core.ValidToken(b.PolicyPartyID, core.MaxIdentifierBytes) || b.LocalPartyID == b.PolicyPartyID || b.ParticipantSet[0] >= b.ParticipantSet[1] || b.ProtocolID != ProtocolCMP || b.Threshold != 1 || !version(b.Version, b.PreviousHash) || !window(b.IssuedAt, b.ExpiresAt) {
		return core.ErrInvalidArgument
	}
	if !((b.ParticipantSet[0] == b.LocalPartyID && b.ParticipantSet[1] == b.PolicyPartyID) || (b.ParticipantSet[0] == b.PolicyPartyID && b.ParticipantSet[1] == b.LocalPartyID)) {
		return core.ErrInvalidArgument
	}
	return nil
}
