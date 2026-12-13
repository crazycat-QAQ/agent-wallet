package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

const MaxPairingEncodedBytes = 8192

type PairingCodec struct{ m modes }

var _ protocol.PairingCodec = (*PairingCodec)(nil)

func NewPairingCodec() (*PairingCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &PairingCodec{m}, nil
}

type pairDeviceDTO struct {
	Instance   string `cbor:"1,keyasint"`
	ID         string `cbor:"2,keyasint"`
	Role       string `cbor:"3,keyasint"`
	Public     []byte `cbor:"4,keyasint"`
	KeyID      []byte `cbor:"5,keyasint"`
	Credential uint64 `cbor:"6,keyasint"`
}

func pairDevice(d model.Device) pairDeviceDTO {
	return pairDeviceDTO{string(d.Instance), d.DeviceID, string(d.Role), d.Key.PublicKey[:], d.Key.KeyID[:], uint64(d.CredentialVersion)}
}
func (d pairDeviceDTO) model() (out model.Device, err error) {
	if len(d.Public) != 32 || len(d.KeyID) != 32 {
		return out, core.ErrInvalidMessageEncoding
	}
	out = model.Device{Instance: core.InstanceID(d.Instance), DeviceID: d.ID, Role: core.NodeRole(d.Role), CredentialVersion: identity.CredentialVersion(d.Credential)}
	copy(out.Key.PublicKey[:], d.Public)
	copy(out.Key.KeyID[:], d.KeyID)
	if out.Validate() != nil {
		return model.Device{}, core.ErrInvalidMessageEncoding
	}
	return out, nil
}

type pairingAuthorizationDTO struct {
	Domain      string        `cbor:"1,keyasint"`
	Version     uint64        `cbor:"2,keyasint"`
	Environment string        `cbor:"3,keyasint"`
	ID          string        `cbor:"4,keyasint"`
	Local       pairDeviceDTO `cbor:"5,keyasint"`
	Policy      pairDeviceDTO `cbor:"6,keyasint"`
	Issued      uint64        `cbor:"7,keyasint"`
	Expiry      uint64        `cbor:"8,keyasint"`
}

func pairingAuthorization(a model.Authorization) pairingAuthorizationDTO {
	return pairingAuthorizationDTO{model.AuthorizationDomain, 1, a.Environment, a.PairingID, pairDevice(a.Devices.Local), pairDevice(a.Devices.Policy), uint64(a.IssuedAt), uint64(a.ExpiresAt)}
}
func (d pairingAuthorizationDTO) model() (out model.Authorization, err error) {
	if d.Domain != model.AuthorizationDomain || d.Version != 1 {
		return out, core.ErrInvalidMessageEncoding
	}
	l, e := d.Local.model()
	if e != nil {
		return out, e
	}
	p, e := d.Policy.model()
	if e != nil {
		return out, e
	}
	out = model.Authorization{Environment: d.Environment, PairingID: d.ID, Devices: model.Devices{Local: l, Policy: p}, IssuedAt: identity.MessageTime(d.Issued), ExpiresAt: identity.MessageTime(d.Expiry)}
	if out.Validate() != nil {
		return model.Authorization{}, core.ErrInvalidMessageEncoding
	}
	return out, nil
}
func (c *PairingCodec) EncodePairingAuthorization(a model.Authorization) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if a.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(pairingAuthorization(a))
}
func (c *PairingCodec) HashPairingAuthorization(a model.Authorization) (identity.MessageDigest, error) {
	raw, e := c.EncodePairingAuthorization(a)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.AuthorizationDomain, raw)), nil
}
func (c *PairingCodec) DecodePairingAuthorization(raw []byte) (model.Authorization, error) {
	bad := func() (model.Authorization, error) { return model.Authorization{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.Authorization{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, MaxPairingEncodedBytes) != nil {
		return bad()
	}
	var d pairingAuthorizationDTO
	if c.m.dec.Unmarshal(raw, &d) != nil {
		return bad()
	}
	out, e := d.model()
	if e != nil {
		return bad()
	}
	want, e := c.EncodePairingAuthorization(out)
	if e != nil || !bytes.Equal(raw, want) {
		return bad()
	}
	return out, nil
}

type pairingSessionDTO struct {
	Domain        string                  `cbor:"1,keyasint"`
	Format        uint64                  `cbor:"2,keyasint"`
	Authorization pairingAuthorizationDTO `cbor:"3,keyasint"`
	Hash          []byte                  `cbor:"4,keyasint"`
	State         string                  `cbor:"5,keyasint"`
	Version       uint64                  `cbor:"6,keyasint"`
	Attempts      uint64                  `cbor:"7,keyasint"`
	Updated       uint64                  `cbor:"8,keyasint"`
}

func (c *PairingCodec) EncodePairingSession(s model.Session) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if s.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	if s.AuthorizationHash != (identity.MessageDigest{}) {
		h, e := c.HashPairingAuthorization(s.Authorization)
		if e != nil || h != s.AuthorizationHash {
			return nil, core.ErrInvalidArgument
		}
	}
	return c.m.enc.Marshal(pairingSessionDTO{model.SessionDomain, 1, pairingAuthorization(s.Authorization), s.AuthorizationHash[:], string(s.State), uint64(s.Version), s.Attempts, uint64(s.UpdatedAt)})
}
func (c *PairingCodec) HashPairingSession(s model.Session) (identity.MessageDigest, error) {
	raw, e := c.EncodePairingSession(s)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.SessionDomain, raw)), nil
}
func (c *PairingCodec) DecodePairingSession(raw []byte) (model.Session, error) {
	bad := func() (model.Session, error) { return model.Session{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.Session{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, MaxPairingEncodedBytes) != nil {
		return bad()
	}
	var d pairingSessionDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.SessionDomain || d.Format != 1 || len(d.Hash) != 32 {
		return bad()
	}
	a, e := d.Authorization.model()
	if e != nil {
		return bad()
	}
	out := model.Session{Authorization: a, State: model.SessionState(d.State), Version: core.StateVersion(d.Version), Attempts: d.Attempts, UpdatedAt: identity.MessageTime(d.Updated)}
	copy(out.AuthorizationHash[:], d.Hash)
	want, e := c.EncodePairingSession(out)
	if e != nil || !bytes.Equal(raw, want) {
		return bad()
	}
	return out, nil
}

type instanceBindingDTO struct {
	Domain        string        `cbor:"1,keyasint"`
	Format        uint64        `cbor:"2,keyasint"`
	Environment   string        `cbor:"3,keyasint"`
	ID            string        `cbor:"4,keyasint"`
	Local         pairDeviceDTO `cbor:"5,keyasint"`
	Policy        pairDeviceDTO `cbor:"6,keyasint"`
	Authorization []byte        `cbor:"7,keyasint"`
	Version       uint64        `cbor:"8,keyasint"`
	Previous      []byte        `cbor:"9,keyasint"`
}

func (c *PairingCodec) EncodeInstanceBinding(b model.InstancePeerBinding) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(instanceBindingDTO{model.InstanceBindingDomain, 1, b.Environment, b.PairingID, pairDevice(b.Devices.Local), pairDevice(b.Devices.Policy), b.AuthorizationHash[:], uint64(b.Version), b.PreviousHash[:]})
}
func (c *PairingCodec) HashInstanceBinding(b model.InstancePeerBinding) (identity.MessageDigest, error) {
	raw, e := c.EncodeInstanceBinding(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.InstanceBindingDomain, raw)), nil
}
func (c *PairingCodec) DecodeInstanceBinding(raw []byte) (model.InstancePeerBinding, error) {
	bad := func() (model.InstancePeerBinding, error) {
		return model.InstancePeerBinding{}, core.ErrInvalidMessageEncoding
	}
	if c == nil {
		return model.InstancePeerBinding{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, MaxPairingEncodedBytes) != nil {
		return bad()
	}
	var d instanceBindingDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.InstanceBindingDomain || d.Format != 1 || len(d.Authorization) != 32 || len(d.Previous) != 32 {
		return bad()
	}
	l, e := d.Local.model()
	if e != nil {
		return bad()
	}
	p, e := d.Policy.model()
	if e != nil {
		return bad()
	}
	out := model.InstancePeerBinding{Environment: d.Environment, PairingID: d.ID, Devices: model.Devices{Local: l, Policy: p}, Version: core.StateVersion(d.Version)}
	copy(out.AuthorizationHash[:], d.Authorization)
	copy(out.PreviousHash[:], d.Previous)
	want, e := c.EncodeInstanceBinding(out)
	if e != nil || !bytes.Equal(raw, want) {
		return bad()
	}
	return out, nil
}

type walletBindingDTO struct {
	Domain          string        `cbor:"1,keyasint"`
	Format          uint64        `cbor:"2,keyasint"`
	Environment     string        `cbor:"3,keyasint"`
	Wallet          string        `cbor:"4,keyasint"`
	Key             string        `cbor:"5,keyasint"`
	InstanceBinding []byte        `cbor:"6,keyasint"`
	Local           pairDeviceDTO `cbor:"7,keyasint"`
	Policy          pairDeviceDTO `cbor:"8,keyasint"`
	LocalParty      string        `cbor:"9,keyasint"`
	PolicyParty     string        `cbor:"10,keyasint"`
	Participants    [2]string     `cbor:"11,keyasint"`
	Protocol        string        `cbor:"12,keyasint"`
	Threshold       uint64        `cbor:"13,keyasint"`
	Version         uint64        `cbor:"14,keyasint"`
	Previous        []byte        `cbor:"15,keyasint"`
	Issued          uint64        `cbor:"16,keyasint"`
	Expiry          uint64        `cbor:"17,keyasint"`
}

func (c *PairingCodec) EncodeWalletBinding(b model.WalletPeerBinding) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(walletBindingDTO{model.WalletBindingDomain, 1, b.Environment, string(b.WalletID), b.KeyRef, b.InstanceBindingHash[:], pairDevice(b.Devices.Local), pairDevice(b.Devices.Policy), b.LocalPartyID, b.PolicyPartyID, b.ParticipantSet, b.ProtocolID, b.Threshold, uint64(b.Version), b.PreviousHash[:], uint64(b.IssuedAt), uint64(b.ExpiresAt)})
}
func (c *PairingCodec) HashWalletBinding(b model.WalletPeerBinding) (identity.MessageDigest, error) {
	raw, e := c.EncodeWalletBinding(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.WalletBindingDomain, raw)), nil
}
func (c *PairingCodec) DecodeWalletBinding(raw []byte) (model.WalletPeerBinding, error) {
	bad := func() (model.WalletPeerBinding, error) {
		return model.WalletPeerBinding{}, core.ErrInvalidMessageEncoding
	}
	if c == nil {
		return model.WalletPeerBinding{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, MaxPairingEncodedBytes) != nil {
		return bad()
	}
	var d walletBindingDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.WalletBindingDomain || d.Format != 1 || len(d.InstanceBinding) != 32 || len(d.Previous) != 32 {
		return bad()
	}
	l, e := d.Local.model()
	if e != nil {
		return bad()
	}
	p, e := d.Policy.model()
	if e != nil {
		return bad()
	}
	out := model.WalletPeerBinding{Environment: d.Environment, WalletID: core.WalletID(d.Wallet), KeyRef: d.Key, Devices: model.Devices{Local: l, Policy: p}, LocalPartyID: d.LocalParty, PolicyPartyID: d.PolicyParty, ParticipantSet: d.Participants, ProtocolID: d.Protocol, Threshold: d.Threshold, Version: core.StateVersion(d.Version), IssuedAt: identity.MessageTime(d.Issued), ExpiresAt: identity.MessageTime(d.Expiry)}
	copy(out.InstanceBindingHash[:], d.InstanceBinding)
	copy(out.PreviousHash[:], d.Previous)
	want, e := c.EncodeWalletBinding(out)
	if e != nil || !bytes.Equal(raw, want) {
		return bad()
	}
	return out, nil
}
