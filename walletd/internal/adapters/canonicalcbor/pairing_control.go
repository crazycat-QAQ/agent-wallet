package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

var _ protocol.PairingControlCodec = (*PairingCodec)(nil)

type pairingDraftDTO struct {
	Domain      string        `cbor:"1,keyasint"`
	Version     uint64        `cbor:"2,keyasint"`
	Environment string        `cbor:"3,keyasint"`
	Instance    string        `cbor:"4,keyasint"`
	Operation   string        `cbor:"5,keyasint"`
	Local       pairDeviceDTO `cbor:"6,keyasint"`
	Policy      pairDeviceDTO `cbor:"7,keyasint"`
	Lifetime    uint64        `cbor:"8,keyasint"`
}

func (c *PairingCodec) EncodePairingDraft(b model.DraftBody) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(pairingDraftDTO{model.DraftDomain, 1, b.Environment, string(b.Instance), string(b.OperationID), pairDevice(b.Devices.Local), pairDevice(b.Devices.Policy), b.LifetimeSeconds})
}
func (c *PairingCodec) HashPairingDraft(b model.DraftBody) (identity.MessageDigest, error) {
	raw, e := c.EncodePairingDraft(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.DraftDomain, raw)), nil
}
func (c *PairingCodec) DecodePairingDraft(raw []byte) (model.DraftBody, error) {
	bad := func() (model.DraftBody, error) { return model.DraftBody{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.DraftBody{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 8192) != nil {
		return bad()
	}
	var d pairingDraftDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.DraftDomain || d.Version != 1 {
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
	out := model.DraftBody{Environment: d.Environment, Instance: core.InstanceID(d.Instance), OperationID: core.OperationID(d.Operation), Devices: model.Devices{Local: l, Policy: p}, LifetimeSeconds: d.Lifetime}
	want, e := c.EncodePairingDraft(out)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return out, nil
}

type pairingReadDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Environment string `cbor:"3,keyasint"`
	Instance    string `cbor:"4,keyasint"`
	ID          string `cbor:"5,keyasint"`
	Operation   string `cbor:"6,keyasint"`
}

func (c *PairingCodec) EncodePairingRead(b model.ReadBody) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(pairingReadDTO{model.ReadDomain, 1, b.Environment, string(b.Instance), b.PairingID, string(b.OperationID)})
}
func (c *PairingCodec) HashPairingRead(b model.ReadBody) (identity.MessageDigest, error) {
	raw, e := c.EncodePairingRead(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.ReadDomain, raw)), nil
}
func (c *PairingCodec) DecodePairingRead(raw []byte) (model.ReadBody, error) {
	bad := func() (model.ReadBody, error) { return model.ReadBody{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.ReadBody{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 2048) != nil {
		return bad()
	}
	var d pairingReadDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.ReadDomain || d.Version != 1 {
		return bad()
	}
	out := model.ReadBody{Environment: d.Environment, Instance: core.InstanceID(d.Instance), PairingID: d.ID, OperationID: core.OperationID(d.Operation)}
	want, e := c.EncodePairingRead(out)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return out, nil
}

type pairingCheckpointDTO struct {
	Domain    string `cbor:"1,keyasint"`
	Version   uint64 `cbor:"2,keyasint"`
	Instance  string `cbor:"3,keyasint"`
	Session   []byte `cbor:"4,keyasint"`
	Previous  []byte `cbor:"5,keyasint"`
	Request   []byte `cbor:"6,keyasint"`
	Proof     []byte `cbor:"7,keyasint"`
	Kind      string `cbor:"8,keyasint"`
	Rejection string `cbor:"9,keyasint"`
}

func (c *PairingCodec) EncodePairingCheckpoint(v model.Checkpoint) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if v.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	raw, e := c.EncodePairingSession(v.Session)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(pairingCheckpointDTO{model.CheckpointDomain, 1, string(v.Instance), raw, v.PreviousHash[:], v.RequestHash[:], v.OwnerProofHash[:], string(v.Kind), string(v.Rejection)})
}
func (c *PairingCodec) HashPairingCheckpoint(v model.Checkpoint) (identity.MessageDigest, error) {
	raw, e := c.EncodePairingCheckpoint(v)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.CheckpointDomain, raw)), nil
}
func (c *PairingCodec) DecodePairingCheckpoint(raw []byte) (model.Checkpoint, error) {
	bad := func() (model.Checkpoint, error) { return model.Checkpoint{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return model.Checkpoint{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 12288) != nil {
		return bad()
	}
	var d pairingCheckpointDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.CheckpointDomain || d.Version != 1 || len(d.Previous) != 32 || len(d.Request) != 32 || len(d.Proof) != 32 {
		return bad()
	}
	s, e := c.DecodePairingSession(d.Session)
	if e != nil {
		return bad()
	}
	out := model.Checkpoint{Instance: core.InstanceID(d.Instance), Session: s, Kind: model.CheckpointKind(d.Kind), Rejection: model.Rejection(d.Rejection)}
	copy(out.PreviousHash[:], d.Previous)
	copy(out.RequestHash[:], d.Request)
	copy(out.OwnerProofHash[:], d.Proof)
	want, e := c.EncodePairingCheckpoint(out)
	if e != nil || !bytes.Equal(want, raw) {
		return bad()
	}
	return out, nil
}
