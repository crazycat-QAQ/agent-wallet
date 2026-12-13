package canonicalcbor

import (
	"crypto/sha256"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

// Codec implements the fixed v1 schema/profile. Use New; a nil receiver or zero
// value fails closed. No caller-supplied encoding modes, domains or hooks exist.
type Codec struct{ modes modes }

var _ protocolports.CanonicalCodec = (*Codec)(nil)

func New() (*Codec, error) {
	m, err := newModes()
	if err != nil {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	return &Codec{modes: m}, nil
}

func (c *Codec) ready() error {
	if c == nil || c.modes.enc == nil || c.modes.dec == nil {
		return domaincore.ErrCanonicalCodecUnavailable
	}
	return nil
}

// Closed union: even this private encoding helper admits only reviewed DTOs.
// Public methods must validate before constructing them, bounding all strings
// and preventing arbitrary/custom-marshaler values from reaching the encoder.
type messageDTO interface {
	*agentDTO | *ownerDTO | *recoveryDTO | *peerDTO |
		signedAgentDTO | signedOwnerDTO | signedRecoveryDTO | signedPeerDTO | instanceInitIntentDTO |
		ownerRotationDTO | agentRotationDTO | deviceRotationDTO | deviceRotationStatementDTO | rotationResolutionDTO
}

func encodeDTO[T messageDTO](c *Codec, dto T) ([]byte, error) {
	b, err := c.modes.enc.Marshal(dto)
	if err != nil {
		return nil, domaincore.ErrInvalidMessageEncoding
	}
	if err := c.modes.validate(b); err != nil {
		return nil, domaincore.ErrInvalidMessageEncoding
	}
	return b, nil
}

// Only typed public methods call this primitive, with their fixed Domain and
// successfully encoded Message. No extra NUL, length, Signature or hex text is
// included. Header.Domain is additionally present inside canonicalMessage.
func hashCanonical(d identitymodel.MessageDomain, canonicalMessage []byte) identitymodel.MessageDigest {
	h := sha256.New()
	h.Write([]byte(d))
	h.Write(canonicalMessage)
	var result identitymodel.MessageDigest
	copy(result[:], h.Sum(nil))
	return result
}

func (c *Codec) EncodeAgentRequest(m identitymodel.AgentRequest) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return encodeDTO(c, agentWire(m))
}

func (c *Codec) HashAgentRequest(m identitymodel.AgentRequest) (identitymodel.MessageDigest, error) {
	b, err := c.EncodeAgentRequest(m)
	if err != nil {
		return identitymodel.MessageDigest{}, err
	}
	return hashCanonical(identitymodel.DomainAgentRequest, b), nil
}

func (c *Codec) EncodeOwnerCommand(m identitymodel.OwnerCommand) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return encodeDTO(c, ownerWire(m))
}

func (c *Codec) HashOwnerCommand(m identitymodel.OwnerCommand) (identitymodel.MessageDigest, error) {
	b, err := c.EncodeOwnerCommand(m)
	if err != nil {
		return identitymodel.MessageDigest{}, err
	}
	return hashCanonical(identitymodel.DomainOwnerCommand, b), nil
}

func (c *Codec) EncodeRecoveryCommand(m identitymodel.RecoveryCommand) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	dto := recoveryDTO(*ownerWire(identitymodel.OwnerCommand(m)))
	return encodeDTO(c, &dto)
}

func (c *Codec) HashRecoveryCommand(m identitymodel.RecoveryCommand) (identitymodel.MessageDigest, error) {
	b, err := c.EncodeRecoveryCommand(m)
	if err != nil {
		return identitymodel.MessageDigest{}, err
	}
	return hashCanonical(identitymodel.DomainRecoveryCommand, b), nil
}

func (c *Codec) EncodePeerEnvelope(m identitymodel.PeerEnvelope) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return encodeDTO(c, peerWire(m))
}

func (c *Codec) HashPeerEnvelope(m identitymodel.PeerEnvelope) (identitymodel.MessageDigest, error) {
	b, err := c.EncodePeerEnvelope(m)
	if err != nil {
		return identitymodel.MessageDigest{}, err
	}
	return hashCanonical(identitymodel.DomainPeerEnvelope, b), nil
}

func (c *Codec) EncodeSignedAgentRequest(m identitymodel.SignedAgentRequest) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	dto, err := signedAgentWire(m)
	if err != nil {
		return nil, err
	}
	return encodeDTO(c, dto)
}

func (c *Codec) EncodeSignedOwnerCommand(m identitymodel.SignedOwnerCommand) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	dto, err := signedOwnerWire(m)
	if err != nil {
		return nil, err
	}
	return encodeDTO(c, dto)
}

func (c *Codec) EncodeSignedRecoveryCommand(m identitymodel.SignedRecoveryCommand) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	dto, err := signedRecoveryWire(m)
	if err != nil {
		return nil, err
	}
	return encodeDTO(c, dto)
}

func (c *Codec) EncodeSignedPeerEnvelope(m identitymodel.SignedPeerEnvelope) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	dto, err := signedPeerWire(m)
	if err != nil {
		return nil, err
	}
	return encodeDTO(c, dto)
}

func (c *Codec) DecodeSignedAgentRequest(data []byte) (identitymodel.SignedAgentRequest, error) {
	if err := c.ready(); err != nil {
		return identitymodel.SignedAgentRequest{}, err
	}
	result, err := c.modes.decodeAgent(data)
	if err != nil {
		return identitymodel.SignedAgentRequest{}, domaincore.ErrInvalidMessageEncoding
	}
	return result, nil
}

func (c *Codec) DecodeSignedOwnerCommand(data []byte) (identitymodel.SignedOwnerCommand, error) {
	if err := c.ready(); err != nil {
		return identitymodel.SignedOwnerCommand{}, err
	}
	result, err := c.modes.decodeOwner(data)
	if err != nil {
		return identitymodel.SignedOwnerCommand{}, domaincore.ErrInvalidMessageEncoding
	}
	return result, nil
}

func (c *Codec) DecodeSignedRecoveryCommand(data []byte) (identitymodel.SignedRecoveryCommand, error) {
	if err := c.ready(); err != nil {
		return identitymodel.SignedRecoveryCommand{}, err
	}
	result, err := c.modes.decodeRecovery(data)
	if err != nil {
		return identitymodel.SignedRecoveryCommand{}, domaincore.ErrInvalidMessageEncoding
	}
	return result, nil
}

func (c *Codec) DecodeSignedPeerEnvelope(data []byte) (identitymodel.SignedPeerEnvelope, error) {
	if err := c.ready(); err != nil {
		return identitymodel.SignedPeerEnvelope{}, err
	}
	result, err := c.modes.decodePeer(data)
	if err != nil {
		return identitymodel.SignedPeerEnvelope{}, domaincore.ErrInvalidMessageEncoding
	}
	return result, nil
}
