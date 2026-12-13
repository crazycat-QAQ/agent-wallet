package canonicalcbor

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Fixed v1 integer keys. Pointer scalars distinguish a present zero/empty value
// from a missing/null field. No field uses omitempty; all listed fields are
// required, including an explicit empty wallet ID for instance scope.
// Only these private DTOs are used by the public typed codec.
type resourceDTO struct {
	Kind       *string `cbor:"1,keyasint"`
	InstanceID *string `cbor:"2,keyasint"`
	WalletID   *string `cbor:"3,keyasint"`
}

type headerDTO struct {
	APIVersion        *uint64      `cbor:"1,keyasint"`
	Domain            *string      `cbor:"2,keyasint"`
	Environment       *string      `cbor:"3,keyasint"`
	Resource          *resourceDTO `cbor:"4,keyasint"`
	Algorithm         *string      `cbor:"5,keyasint"`
	KeyID             []byte       `cbor:"6,keyasint"`
	CredentialVersion *uint64      `cbor:"7,keyasint"`
	BodyType          *string      `cbor:"8,keyasint"`
	BodyHash          []byte       `cbor:"9,keyasint"`
}

type sessionDTO struct {
	MessageID *string `cbor:"1,keyasint"`
	SessionID *string `cbor:"2,keyasint"`
	Sequence  *uint64 `cbor:"3,keyasint"`
	IssuedAt  *uint64 `cbor:"4,keyasint"`
	Expiry    *uint64 `cbor:"5,keyasint"`
}

type requestDTO struct {
	RequestID      *string `cbor:"1,keyasint"`
	IdempotencyKey *string `cbor:"2,keyasint"`
}

type agentDTO struct {
	Header  *headerDTO  `cbor:"1,keyasint"`
	AgentID *string     `cbor:"2,keyasint"`
	Replay  *sessionDTO `cbor:"3,keyasint"`
	Request *requestDTO `cbor:"4,keyasint"`
}

type ownerDTO struct {
	Header              *headerDTO  `cbor:"1,keyasint"`
	MessageID           *string     `cbor:"2,keyasint"`
	Request             *requestDTO `cbor:"3,keyasint"`
	CommandSequence     *uint64     `cbor:"4,keyasint"`
	PreviousCommandHash []byte      `cbor:"5,keyasint"`
	IssuedAt            *uint64     `cbor:"6,keyasint"`
	Expiry              *uint64     `cbor:"7,keyasint"`
}

// Identical field numbers do not mean identical signature domains/types.
type recoveryDTO ownerDTO

type peerDTO struct {
	Header           *headerDTO  `cbor:"1,keyasint"`
	SenderInstanceID *string     `cbor:"2,keyasint"`
	SenderDeviceID   *string     `cbor:"3,keyasint"`
	SenderRole       *string     `cbor:"4,keyasint"`
	Replay           *sessionDTO `cbor:"5,keyasint"`
	Request          *requestDTO `cbor:"6,keyasint"`
}

type signedAgentDTO struct {
	Message   *agentDTO `cbor:"1,keyasint"`
	Signature []byte    `cbor:"2,keyasint"`
}

type signedOwnerDTO struct {
	Message   *ownerDTO `cbor:"1,keyasint"`
	Signature []byte    `cbor:"2,keyasint"`
}

type signedRecoveryDTO struct {
	Message   *recoveryDTO `cbor:"1,keyasint"`
	Signature []byte       `cbor:"2,keyasint"`
}

type signedPeerDTO struct {
	Message   *peerDTO `cbor:"1,keyasint"`
	Signature []byte   `cbor:"2,keyasint"`
}

func ptr[T any](v T) *T { return &v }

func headerWire(h identitymodel.MessageHeader) *headerDTO {
	return &headerDTO{
		APIVersion: ptr(h.APIVersion), Domain: ptr(string(h.Domain)), Environment: ptr(h.Environment),
		Resource:  &resourceDTO{ptr(string(h.Resource.Kind)), ptr(string(h.Resource.InstanceID)), ptr(string(h.Resource.WalletID))},
		Algorithm: ptr(string(h.Algorithm)), KeyID: h.KeyID[:], CredentialVersion: ptr(uint64(h.CredentialVersion)),
		BodyType: ptr(string(h.BodyType)), BodyHash: h.BodyHash[:],
	}
}

func sessionWire(p identitymodel.SessionReplay) *sessionDTO {
	return &sessionDTO{ptr(p.MessageID), ptr(p.SessionID), ptr(p.Sequence), ptr(uint64(p.IssuedAt)), ptr(uint64(p.Expiry))}
}

func requestWire(r identitymodel.RequestBinding) *requestDTO {
	return &requestDTO{ptr(r.RequestID), ptr(r.IdempotencyKey)}
}

func agentWire(m identitymodel.AgentRequest) *agentDTO {
	return &agentDTO{headerWire(m.Header), ptr(m.AgentID), sessionWire(m.Replay), requestWire(m.Request)}
}

func ownerWire(m identitymodel.OwnerCommand) *ownerDTO {
	return &ownerDTO{headerWire(m.Header), ptr(m.MessageID), requestWire(m.Request), ptr(m.CommandSequence), m.PreviousCommandHash[:], ptr(uint64(m.IssuedAt)), ptr(uint64(m.Expiry))}
}

func peerWire(m identitymodel.PeerEnvelope) *peerDTO {
	return &peerDTO{headerWire(m.Header), ptr(string(m.SenderInstanceID)), ptr(m.SenderDeviceID), ptr(string(m.SenderRole)), sessionWire(m.Replay), requestWire(m.Request)}
}

// Conversion is typed and validates before allocating/encoding. No arbitrary
// application values, raw bodies or custom CBOR hooks can enter through it.
func signedAgentWire(m identitymodel.SignedAgentRequest) (signedAgentDTO, error) {
	if err := m.Validate(); err != nil {
		return signedAgentDTO{}, err
	}
	return signedAgentDTO{agentWire(m.Message), m.Signature[:]}, nil
}

func signedOwnerWire(m identitymodel.SignedOwnerCommand) (signedOwnerDTO, error) {
	if err := m.Validate(); err != nil {
		return signedOwnerDTO{}, err
	}
	return signedOwnerDTO{ownerWire(m.Message), m.Signature[:]}, nil
}

func signedRecoveryWire(m identitymodel.SignedRecoveryCommand) (signedRecoveryDTO, error) {
	if err := m.Validate(); err != nil {
		return signedRecoveryDTO{}, err
	}
	wire := recoveryDTO(*ownerWire(identitymodel.OwnerCommand(m.Message)))
	return signedRecoveryDTO{&wire, m.Signature[:]}, nil
}

func signedPeerWire(m identitymodel.SignedPeerEnvelope) (signedPeerDTO, error) {
	if err := m.Validate(); err != nil {
		return signedPeerDTO{}, err
	}
	return signedPeerDTO{peerWire(m.Message), m.Signature[:]}, nil
}

func (d *headerDTO) value() (identitymodel.MessageHeader, error) {
	if d == nil || d.APIVersion == nil || d.Domain == nil || d.Environment == nil || d.Resource == nil ||
		d.Resource.Kind == nil || d.Resource.InstanceID == nil || d.Resource.WalletID == nil ||
		d.Algorithm == nil || len(d.KeyID) != 32 || d.CredentialVersion == nil || d.BodyType == nil || len(d.BodyHash) != 32 {
		return identitymodel.MessageHeader{}, errInvalidCBOR
	}
	return identitymodel.MessageHeader{
		APIVersion: *d.APIVersion, Domain: identitymodel.MessageDomain(*d.Domain), Environment: *d.Environment,
		Resource:  identitymodel.MessageResource{Kind: identitymodel.ResourceKind(*d.Resource.Kind), InstanceID: domaincore.InstanceID(*d.Resource.InstanceID), WalletID: domaincore.WalletID(*d.Resource.WalletID)},
		Algorithm: identitymodel.SignatureAlgorithm(*d.Algorithm), KeyID: identitymodel.SigningKeyID(d.KeyID), CredentialVersion: domaincore.StateVersion(*d.CredentialVersion),
		BodyType: identitymodel.BodyType(*d.BodyType), BodyHash: identitymodel.MessageDigest(d.BodyHash),
	}, nil
}

func (d *sessionDTO) value() (identitymodel.SessionReplay, error) {
	if d == nil || d.MessageID == nil || d.SessionID == nil || d.Sequence == nil || d.IssuedAt == nil || d.Expiry == nil {
		return identitymodel.SessionReplay{}, errInvalidCBOR
	}
	return identitymodel.SessionReplay{MessageID: *d.MessageID, SessionID: *d.SessionID, Sequence: *d.Sequence, IssuedAt: identitymodel.MessageTime(*d.IssuedAt), Expiry: identitymodel.MessageTime(*d.Expiry)}, nil
}

func (d *requestDTO) value() (identitymodel.RequestBinding, error) {
	if d == nil || d.RequestID == nil || d.IdempotencyKey == nil {
		return identitymodel.RequestBinding{}, errInvalidCBOR
	}
	return identitymodel.RequestBinding{RequestID: *d.RequestID, IdempotencyKey: *d.IdempotencyKey}, nil
}

func (d *agentDTO) value() (identitymodel.AgentRequest, error) {
	if d == nil || d.AgentID == nil {
		return identitymodel.AgentRequest{}, errInvalidCBOR
	}
	h, err := d.Header.value()
	if err != nil {
		return identitymodel.AgentRequest{}, err
	}
	p, err := d.Replay.value()
	if err != nil {
		return identitymodel.AgentRequest{}, err
	}
	r, err := d.Request.value()
	if err != nil {
		return identitymodel.AgentRequest{}, err
	}
	return identitymodel.AgentRequest{Header: h, AgentID: *d.AgentID, Replay: p, Request: r}, nil
}

func (d *ownerDTO) value() (identitymodel.OwnerCommand, error) {
	if d == nil || d.MessageID == nil || d.CommandSequence == nil || len(d.PreviousCommandHash) != 32 || d.IssuedAt == nil || d.Expiry == nil {
		return identitymodel.OwnerCommand{}, errInvalidCBOR
	}
	h, err := d.Header.value()
	if err != nil {
		return identitymodel.OwnerCommand{}, err
	}
	r, err := d.Request.value()
	if err != nil {
		return identitymodel.OwnerCommand{}, err
	}
	return identitymodel.OwnerCommand{Header: h, MessageID: *d.MessageID, Request: r, CommandSequence: *d.CommandSequence, PreviousCommandHash: identitymodel.MessageDigest(d.PreviousCommandHash), IssuedAt: identitymodel.MessageTime(*d.IssuedAt), Expiry: identitymodel.MessageTime(*d.Expiry)}, nil
}

func (d *peerDTO) value() (identitymodel.PeerEnvelope, error) {
	if d == nil || d.SenderInstanceID == nil || d.SenderDeviceID == nil || d.SenderRole == nil {
		return identitymodel.PeerEnvelope{}, errInvalidCBOR
	}
	h, err := d.Header.value()
	if err != nil {
		return identitymodel.PeerEnvelope{}, err
	}
	p, err := d.Replay.value()
	if err != nil {
		return identitymodel.PeerEnvelope{}, err
	}
	r, err := d.Request.value()
	if err != nil {
		return identitymodel.PeerEnvelope{}, err
	}
	return identitymodel.PeerEnvelope{Header: h, SenderInstanceID: domaincore.InstanceID(*d.SenderInstanceID), SenderDeviceID: *d.SenderDeviceID, SenderRole: domaincore.NodeRole(*d.SenderRole), Replay: p, Request: r}, nil
}

// Schema admission only, used by the public typed codec's decode methods.
// The re-encode comparison also rules out library field aliases, omitted fields,
// alternate byte-array representations and scalar conversions. No partial DTO
// or upstream error (which may echo attacker input) escapes on failure.
func decodeDTO[T any](m modes, data []byte) (T, error) {
	var zero T
	if err := m.validate(data); err != nil {
		return zero, err
	}
	var candidate T
	if err := m.dec.Unmarshal(data, &candidate); err != nil {
		return zero, errInvalidCBOR
	}
	encoded, err := m.enc.Marshal(candidate)
	if err != nil || !bytes.Equal(data, encoded) {
		return zero, errInvalidCBOR
	}
	return candidate, nil
}

func (m modes) decodeAgent(data []byte) (identitymodel.SignedAgentRequest, error) {
	d, err := decodeDTO[signedAgentDTO](m, data)
	if err != nil {
		return identitymodel.SignedAgentRequest{}, err
	}
	if len(d.Signature) != 64 {
		return identitymodel.SignedAgentRequest{}, errInvalidCBOR
	}
	value, err := d.Message.value()
	if err != nil {
		return identitymodel.SignedAgentRequest{}, errInvalidCBOR
	}
	result := identitymodel.SignedAgentRequest{Message: value, Signature: identitymodel.MessageSignature(d.Signature)}
	if result.Validate() != nil {
		return identitymodel.SignedAgentRequest{}, errInvalidCBOR
	}
	return result, nil
}

func (m modes) decodeOwner(data []byte) (identitymodel.SignedOwnerCommand, error) {
	d, err := decodeDTO[signedOwnerDTO](m, data)
	if err != nil {
		return identitymodel.SignedOwnerCommand{}, err
	}
	if len(d.Signature) != 64 {
		return identitymodel.SignedOwnerCommand{}, errInvalidCBOR
	}
	value, err := d.Message.value()
	if err != nil {
		return identitymodel.SignedOwnerCommand{}, errInvalidCBOR
	}
	result := identitymodel.SignedOwnerCommand{Message: value, Signature: identitymodel.MessageSignature(d.Signature)}
	if result.Validate() != nil {
		return identitymodel.SignedOwnerCommand{}, errInvalidCBOR
	}
	return result, nil
}

func (m modes) decodeRecovery(data []byte) (identitymodel.SignedRecoveryCommand, error) {
	d, err := decodeDTO[signedRecoveryDTO](m, data)
	if err != nil {
		return identitymodel.SignedRecoveryCommand{}, err
	}
	if len(d.Signature) != 64 {
		return identitymodel.SignedRecoveryCommand{}, errInvalidCBOR
	}
	value, err := (*ownerDTO)(d.Message).value()
	if err != nil {
		return identitymodel.SignedRecoveryCommand{}, errInvalidCBOR
	}
	result := identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(value), Signature: identitymodel.MessageSignature(d.Signature)}
	if result.Validate() != nil {
		return identitymodel.SignedRecoveryCommand{}, errInvalidCBOR
	}
	return result, nil
}

func (m modes) decodePeer(data []byte) (identitymodel.SignedPeerEnvelope, error) {
	d, err := decodeDTO[signedPeerDTO](m, data)
	if err != nil {
		return identitymodel.SignedPeerEnvelope{}, err
	}
	if len(d.Signature) != 64 {
		return identitymodel.SignedPeerEnvelope{}, errInvalidCBOR
	}
	value, err := d.Message.value()
	if err != nil {
		return identitymodel.SignedPeerEnvelope{}, errInvalidCBOR
	}
	result := identitymodel.SignedPeerEnvelope{Message: value, Signature: identitymodel.MessageSignature(d.Signature)}
	if result.Validate() != nil {
		return identitymodel.SignedPeerEnvelope{}, errInvalidCBOR
	}
	return result, nil
}
