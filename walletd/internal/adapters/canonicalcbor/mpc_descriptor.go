package canonicalcbor

import (
	"bytes"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
)

const descriptorDomain = "agent-wallet/mpc-session-descriptor/v1"
const MaxDescriptorBytes = 8192

type participantDTO struct {
	Device pairDeviceDTO `cbor:"1,keyasint"`
	Party  string        `cbor:"2,keyasint"`
}
type descriptorDTO struct {
	Domain      string         `cbor:"1,keyasint"`
	Version     uint64         `cbor:"2,keyasint"`
	Scope       mpcScopeDTO    `cbor:"3,keyasint"`
	Local       participantDTO `cbor:"4,keyasint"`
	Policy      participantDTO `cbor:"5,keyasint"`
	Coordinator string         `cbor:"6,keyasint"`
	Created     uint64         `cbor:"7,keyasint"`
	Expires     uint64         `cbor:"8,keyasint"`
}

func (c *MPCEnvelopeCodec) EncodeDescriptor(d m.Descriptor) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if d.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	raw, err := c.m.enc.Marshal(descriptorDTO{descriptorDomain, 1, mpcScope(d.Scope), participantDTO{pairDevice(d.Local.Device), d.Local.PartyID}, participantDTO{pairDevice(d.Policy.Device), d.Policy.PartyID}, string(d.Coordinator), uint64(d.CreatedAt), uint64(d.ExpiresAt)})
	if err != nil || len(raw) > MaxDescriptorBytes {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func (c *MPCEnvelopeCodec) HashDescriptor(d m.Descriptor) (identity.MessageDigest, error) {
	raw, err := c.EncodeDescriptor(d)
	if err != nil {
		return identity.MessageDigest{}, err
	}
	return identity.MessageDigest(auditDigest(descriptorDomain, raw)), nil
}
func (c *MPCEnvelopeCodec) DecodeDescriptor(raw []byte) (m.Descriptor, error) {
	bad := func() (m.Descriptor, error) { return m.Descriptor{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return m.Descriptor{}, core.ErrCanonicalCodecUnavailable
	}
	var w descriptorDTO
	if c.m.validateBounded(raw, MaxDescriptorBytes) != nil || c.m.dec.Unmarshal(raw, &w) != nil || w.Domain != descriptorDomain || w.Version != 1 {
		return bad()
	}
	scope, e := w.Scope.model()
	l, le := w.Local.Device.model()
	p, pe := w.Policy.Device.model()
	if e != nil || le != nil || pe != nil {
		return bad()
	}
	d := m.Descriptor{Scope: scope, Local: m.Participant{Device: l, PartyID: w.Local.Party}, Policy: m.Participant{Device: p, PartyID: w.Policy.Party}, Coordinator: core.InstanceID(w.Coordinator), CreatedAt: identity.MessageTime(w.Created), ExpiresAt: identity.MessageTime(w.Expires)}
	again, err := c.EncodeDescriptor(d)
	if err != nil || !bytes.Equal(raw, again) {
		return bad()
	}
	return d, nil
}
