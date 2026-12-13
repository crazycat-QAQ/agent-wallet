package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

type PeeringCodec struct{ m modes }

func NewPeeringCodec() (*PeeringCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &PeeringCodec{m}, nil
}

type peerCommandDTO struct {
	Domain     string `cbor:"1,keyasint"`
	Format     uint64 `cbor:"2,keyasint"`
	Action     string `cbor:"3,keyasint"`
	Env        string `cbor:"4,keyasint"`
	Instance   string `cbor:"5,keyasint"`
	Pair       string `cbor:"6,keyasint"`
	Op         string `cbor:"7,keyasint"`
	Wallet     string `cbor:"8,keyasint"`
	Version    uint64 `cbor:"9,keyasint"`
	Profile    string `cbor:"10,keyasint"`
	Payload    []byte `cbor:"11,keyasint"`
	Possession []byte `cbor:"12,keyasint"`
}

func (c *PeeringCodec) EncodePeerCommand(b model.Command) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(peerCommandDTO{model.CommandDomain, 1, string(b.Action), b.Environment, string(b.Instance), b.PairingID, string(b.OperationID), string(b.WalletID), uint64(b.Version), b.Profile, append([]byte{}, b.Payload...), append([]byte{}, b.Possession...)})
}
func (c *PeeringCodec) HashPeerCommand(b model.Command) (identity.MessageDigest, error) {
	raw, e := c.EncodePeerCommand(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.CommandDomain, raw)), nil
}
func (c *PeeringCodec) DecodePeerCommand(raw []byte) (model.Command, error) {
	bad := func() (model.Command, error) { return model.Command{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.Command{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 64<<10) != nil {
		return bad()
	}
	var d peerCommandDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.CommandDomain || d.Format != 1 {
		return bad()
	}
	v := model.Command{Action: model.Action(d.Action), Environment: d.Env, Instance: core.InstanceID(d.Instance), PairingID: d.Pair, OperationID: core.OperationID(d.Op), WalletID: core.WalletID(d.Wallet), Version: core.StateVersion(d.Version), Profile: d.Profile, Payload: d.Payload, Possession: d.Possession}
	want, e := c.EncodePeerCommand(v)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return v, nil
}

type peerRecordDTO struct {
	Domain   string `cbor:"1,keyasint"`
	Format   uint64 `cbor:"2,keyasint"`
	Instance string `cbor:"3,keyasint"`
	Env      string `cbor:"4,keyasint"`
	Pair     string `cbor:"5,keyasint"`
	Kind     string `cbor:"6,keyasint"`
	ID       string `cbor:"7,keyasint"`
	Version  uint64 `cbor:"8,keyasint"`
	Previous []byte `cbor:"9,keyasint"`
	State    string `cbor:"10,keyasint"`
	Payload  []byte `cbor:"11,keyasint"`
	Source   []byte `cbor:"12,keyasint"`
	At       uint64 `cbor:"13,keyasint"`
}

func (c *PeeringCodec) EncodePeerRecord(b model.Record) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(peerRecordDTO{model.RecordDomain, 1, string(b.Instance), b.Environment, b.PairingID, string(b.Kind), b.ID, uint64(b.Version), b.PreviousHash[:], b.State, b.Payload, b.SourceHash[:], uint64(b.UpdatedAt)})
}
func (c *PeeringCodec) HashPeerRecord(b model.Record) (identity.MessageDigest, error) {
	raw, e := c.EncodePeerRecord(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.RecordDomain, raw)), nil
}
func (c *PeeringCodec) DecodePeerRecord(raw []byte) (model.Record, error) {
	bad := func() (model.Record, error) { return model.Record{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.Record{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 64<<10) != nil {
		return bad()
	}
	var d peerRecordDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.RecordDomain || d.Format != 1 || len(d.Previous) != 32 || len(d.Source) != 32 {
		return bad()
	}
	v := model.Record{Instance: core.InstanceID(d.Instance), Environment: d.Env, PairingID: d.Pair, Kind: model.Kind(d.Kind), ID: d.ID, Version: core.StateVersion(d.Version), State: d.State, Payload: d.Payload, UpdatedAt: identity.MessageTime(d.At)}
	copy(v.PreviousHash[:], d.Previous)
	copy(v.SourceHash[:], d.Source)
	want, e := c.EncodePeerRecord(v)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return v, nil
}

type certificateStatementDTO struct {
	Domain        string        `cbor:"1,keyasint"`
	Format        uint64        `cbor:"2,keyasint"`
	Env           string        `cbor:"3,keyasint"`
	Pair          string        `cbor:"4,keyasint"`
	Local         pairDeviceDTO `cbor:"5,keyasint"`
	Policy        pairDeviceDTO `cbor:"6,keyasint"`
	Issuer        string        `cbor:"7,keyasint"`
	Authorization []byte        `cbor:"8,keyasint"`
	SPKI          []byte        `cbor:"9,keyasint"`
	Serial        string        `cbor:"10,keyasint"`
	Version       uint64        `cbor:"11,keyasint"`
	Before        uint64        `cbor:"12,keyasint"`
	After         uint64        `cbor:"13,keyasint"`
}

func (c *PeeringCodec) EncodeCertificateStatement(s model.CertificateStatement) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if s.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(certificateStatementDTO{model.CertificateDomain, 1, s.Environment, s.PairingID, pairDevice(s.Devices.Local), pairDevice(s.Devices.Policy), string(s.Issuer), s.AuthorizationHash[:], s.SPKIHash[:], s.Serial, uint64(s.Version), uint64(s.NotBefore), uint64(s.NotAfter)})
}
func (c *PeeringCodec) HashCertificateStatement(s model.CertificateStatement) (identity.MessageDigest, error) {
	raw, e := c.EncodeCertificateStatement(s)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.CertificateDomain, raw)), nil
}
func (c *PeeringCodec) DecodeCertificateStatement(raw []byte) (model.CertificateStatement, error) {
	bad := func() (model.CertificateStatement, error) {
		return model.CertificateStatement{}, core.ErrInvalidMessageEncoding
	}
	if c == nil {
		return model.CertificateStatement{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 8192) != nil {
		return bad()
	}
	var d certificateStatementDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.CertificateDomain || d.Format != 1 || len(d.Authorization) != 32 || len(d.SPKI) != 32 {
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
	v := model.CertificateStatement{Environment: d.Env, PairingID: d.Pair, Devices: pairing.Devices{Local: l, Policy: p}, Issuer: core.InstanceID(d.Issuer), Serial: d.Serial, Version: core.StateVersion(d.Version), NotBefore: identity.MessageTime(d.Before), NotAfter: identity.MessageTime(d.After)}
	copy(v.AuthorizationHash[:], d.Authorization)
	copy(v.SPKIHash[:], d.SPKI)
	want, e := c.EncodeCertificateStatement(v)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return v, nil
}
