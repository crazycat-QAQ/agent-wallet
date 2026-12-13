package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type MPCEnvelopeCodec struct{ m modes }

var _ protocol.MPCEnvelopeCodec = (*MPCEnvelopeCodec)(nil)

func NewMPCEnvelopeCodec() (*MPCEnvelopeCodec, error) {
	m, err := newModes()
	if err != nil {
		return nil, err
	}
	return &MPCEnvelopeCodec{m}, nil
}

type mpcOperationDTO struct {
	Kind       string `cbor:"1,keyasint"`
	Request    string `cbor:"2,keyasint"`
	Plan       []byte `cbor:"3,keyasint"`
	Config     string `cbor:"4,keyasint"`
	AuthKind   string `cbor:"5,keyasint"`
	Proof      []byte `cbor:"6,keyasint"`
	Receipt    []byte `cbor:"7,keyasint"`
	Creation   string `cbor:"8,keyasint"`
	Refresh    string `cbor:"9,keyasint"`
	OldConfig  string `cbor:"10,keyasint"`
	OwnerProof []byte `cbor:"11,keyasint"`
}

func mpcOperation(v model.OperationContext) mpcOperationDTO {
	return mpcOperationDTO{string(v.Kind), v.RequestID, v.PlanHash[:], v.ActiveConfigID, string(v.AuthorizationKind), v.RequestProofHash[:], v.AuthorizationReceiptHash[:], v.WalletCreationID, v.RefreshSessionID, v.OldActiveConfigID, v.OwnerCommandHash[:]}
}
func (d mpcOperationDTO) model() (model.OperationContext, error) {
	if len(d.Plan) != 32 || len(d.Proof) != 32 || len(d.Receipt) != 32 || len(d.OwnerProof) != 32 {
		return model.OperationContext{}, core.ErrInvalidMessageEncoding
	}
	v := model.OperationContext{Kind: model.OperationKind(d.Kind), RequestID: d.Request, ActiveConfigID: d.Config, AuthorizationKind: signing.AuthorizationKind(d.AuthKind), WalletCreationID: d.Creation, RefreshSessionID: d.Refresh, OldActiveConfigID: d.OldConfig}
	copy(v.PlanHash[:], d.Plan)
	copy(v.RequestProofHash[:], d.Proof)
	copy(v.AuthorizationReceiptHash[:], d.Receipt)
	copy(v.OwnerCommandHash[:], d.OwnerProof)
	return v, v.Validate()
}

type mpcScopeDTO struct {
	Version      uint64          `cbor:"1,keyasint"`
	Protocol     string          `cbor:"2,keyasint"`
	Environment  string          `cbor:"3,keyasint"`
	Wallet       string          `cbor:"4,keyasint"`
	KeyRef       string          `cbor:"5,keyasint"`
	Session      string          `cbor:"6,keyasint"`
	BindingHash  []byte          `cbor:"7,keyasint"`
	Binding      uint64          `cbor:"8,keyasint"`
	Participants [2]string       `cbor:"9,keyasint"`
	Operation    mpcOperationDTO `cbor:"10,keyasint"`
}

func mpcScope(v model.Scope) mpcScopeDTO {
	return mpcScopeDTO{v.ProtocolVersion, v.ProtocolID, v.Environment, string(v.WalletID), v.KeyRef, v.SessionID, v.WalletBindingHash[:], uint64(v.WalletBindingVersion), v.ParticipantSet, mpcOperation(v.Operation)}
}
func (d mpcScopeDTO) model() (model.Scope, error) {
	op, err := d.Operation.model()
	if err != nil || len(d.BindingHash) != 32 {
		return model.Scope{}, core.ErrInvalidMessageEncoding
	}
	v := model.Scope{ProtocolVersion: d.Version, ProtocolID: d.Protocol, Environment: d.Environment, WalletID: core.WalletID(d.Wallet), KeyRef: d.KeyRef, SessionID: d.Session, WalletBindingVersion: core.StateVersion(d.Binding), ParticipantSet: d.Participants, Operation: op}
	copy(v.WalletBindingHash[:], d.BindingHash)
	return v, v.Validate()
}

type mpcSenderDTO struct {
	Instance string `cbor:"1,keyasint"`
	Device   string `cbor:"2,keyasint"`
	Party    string `cbor:"3,keyasint"`
	Role     string `cbor:"4,keyasint"`
	Key      []byte `cbor:"5,keyasint"`
	Version  uint64 `cbor:"6,keyasint"`
}

func mpcSender(v model.Sender) mpcSenderDTO {
	return mpcSenderDTO{string(v.InstanceID), v.DeviceID, v.PartyID, string(v.Role), v.KeyID[:], uint64(v.CredentialVersion)}
}
func (d mpcSenderDTO) model() (model.Sender, error) {
	if len(d.Key) != 32 {
		return model.Sender{}, core.ErrInvalidMessageEncoding
	}
	v := model.Sender{InstanceID: core.InstanceID(d.Instance), DeviceID: d.Device, PartyID: d.Party, Role: core.NodeRole(d.Role), CredentialVersion: identity.CredentialVersion(d.Version)}
	copy(v.KeyID[:], d.Key)
	return v, v.Validate()
}

type mpcHeaderDTO struct {
	Domain    string       `cbor:"1,keyasint"`
	Format    uint64       `cbor:"2,keyasint"`
	Scope     mpcScopeDTO  `cbor:"3,keyasint"`
	Sender    mpcSenderDTO `cbor:"4,keyasint"`
	Round     uint64       `cbor:"5,keyasint"`
	Type      string       `cbor:"6,keyasint"`
	Message   string       `cbor:"7,keyasint"`
	Broadcast bool         `cbor:"8,keyasint"`
	Payload   []byte       `cbor:"9,keyasint"`
	Size      uint64       `cbor:"10,keyasint"`
	Issued    uint64       `cbor:"11,keyasint"`
	Expiry    uint64       `cbor:"12,keyasint"`
}

func (c *MPCEnvelopeCodec) EncodeMPCHeader(h model.Header) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if h.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	raw, err := c.m.enc.Marshal(mpcHeaderDTO{model.HeaderDomain, 1, mpcScope(h.Scope), mpcSender(h.Sender), h.Round, h.MessageType, h.MessageID, h.Broadcast, h.PayloadHash[:], h.PayloadBytes, uint64(h.IssuedAt), uint64(h.ExpiresAt)})
	if err != nil || len(raw) > model.MaxHeaderBytes {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func (c *MPCEnvelopeCodec) HashMPCHeader(h model.Header) (identity.MessageDigest, error) {
	raw, err := c.EncodeMPCHeader(h)
	if err != nil {
		return identity.MessageDigest{}, err
	}
	return identity.MessageDigest(auditDigest(model.HeaderDomain, raw)), nil
}
func (c *MPCEnvelopeCodec) HashMPCPayload(payload []byte) (identity.MessageDigest, error) {
	if c == nil || c.m.enc == nil {
		return identity.MessageDigest{}, core.ErrCanonicalCodecUnavailable
	}
	if len(payload) > model.MaxPayloadBytes {
		return identity.MessageDigest{}, core.ErrInvalidArgument
	}
	h := sha256.New()
	_, _ = h.Write([]byte(model.PayloadDomain + "\x00"))
	_, _ = h.Write(payload)
	return identity.MessageDigest(h.Sum(nil)), nil
}
func (c *MPCEnvelopeCodec) DecodeMPCHeader(raw []byte) (model.Header, error) {
	bad := func() (model.Header, error) { return model.Header{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return model.Header{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, model.MaxHeaderBytes) != nil {
		return bad()
	}
	var d mpcHeaderDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.HeaderDomain || d.Format != 1 || len(d.Payload) != 32 {
		return bad()
	}
	scope, se := d.Scope.model()
	sender, de := d.Sender.model()
	if se != nil || de != nil {
		return bad()
	}
	h := model.Header{Scope: scope, Sender: sender, Round: d.Round, MessageType: d.Type, MessageID: d.Message, Broadcast: d.Broadcast, PayloadBytes: d.Size, IssuedAt: identity.MessageTime(d.Issued), ExpiresAt: identity.MessageTime(d.Expiry)}
	copy(h.PayloadHash[:], d.Payload)
	again, err := c.EncodeMPCHeader(h)
	if err != nil || !bytes.Equal(raw, again) {
		return bad()
	}
	return h, nil
}

type mpcEnvelopeDTO struct {
	Domain    string `cbor:"1,keyasint"`
	Format    uint64 `cbor:"2,keyasint"`
	Header    []byte `cbor:"3,keyasint"`
	Payload   []byte `cbor:"4,keyasint"`
	Signature []byte `cbor:"5,keyasint"`
}

func (c *MPCEnvelopeCodec) EncodeMPCEnvelope(e model.Envelope) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if e.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	payload := e.PayloadBytes()
	defer clear(payload)
	hash, err := c.HashMPCPayload(payload)
	if err != nil || hash != e.Header.PayloadHash {
		return nil, core.ErrScopeMismatch
	}
	header, err := c.EncodeMPCHeader(e.Header)
	if err != nil {
		return nil, err
	}
	raw, err := c.m.enc.Marshal(mpcEnvelopeDTO{model.EnvelopeDomain, 1, header, payload, e.Signature[:]})
	if err != nil || len(raw) > model.MaxEnvelopeBytes {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func (c *MPCEnvelopeCodec) DecodeMPCEnvelope(raw []byte) (model.Envelope, error) {
	bad := func() (model.Envelope, error) { return model.Envelope{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return model.Envelope{}, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, model.MaxEnvelopeBytes) != nil {
		return bad()
	}
	var d mpcEnvelopeDTO
	defer func() { clear(d.Payload) }()
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.EnvelopeDomain || d.Format != 1 || len(d.Signature) != 64 || len(d.Payload) > model.MaxPayloadBytes {
		return bad()
	}
	h, err := c.DecodeMPCHeader(d.Header)
	if err != nil {
		return bad()
	}
	e, err := model.NewEnvelope(h, d.Payload, identity.MessageSignature(d.Signature))
	if err != nil {
		return bad()
	}
	again, err := c.EncodeMPCEnvelope(e)
	defer clear(again)
	if err != nil || !bytes.Equal(raw, again) {
		e.Destroy()
		return bad()
	}
	return e, nil
}
