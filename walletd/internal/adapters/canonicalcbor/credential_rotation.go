package canonicalcbor

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"slices"
)

var _ protocolports.CredentialRotationCodec = (*Codec)(nil)

type ownerRotationDTO struct {
	Version           uint64 `cbor:"1,keyasint"`
	InstanceID        string `cbor:"2,keyasint"`
	OperationID       string `cbor:"3,keyasint"`
	PreviousVersion   uint64 `cbor:"4,keyasint"`
	PreviousRecord    uint64 `cbor:"5,keyasint"`
	CredentialVersion uint64 `cbor:"6,keyasint"`
	PublicKey         []byte `cbor:"7,keyasint"`
}

type agentRotationDTO struct {
	Version           uint64   `cbor:"1,keyasint"`
	InstanceID        string   `cbor:"2,keyasint"`
	WalletID          string   `cbor:"3,keyasint"`
	OperationID       string   `cbor:"4,keyasint"`
	AgentID           string   `cbor:"5,keyasint"`
	PreviousVersion   uint64   `cbor:"6,keyasint"`
	PreviousRecord    uint64   `cbor:"7,keyasint"`
	PreviousBinding   uint64   `cbor:"8,keyasint"`
	CredentialVersion uint64   `cbor:"9,keyasint"`
	BindingVersion    uint64   `cbor:"10,keyasint"`
	PublicKey         []byte   `cbor:"11,keyasint"`
	Scopes            []string `cbor:"12,keyasint"`
}

type deviceRotationDTO struct {
	Version           uint64 `cbor:"1,keyasint"`
	InstanceID        string `cbor:"2,keyasint"`
	OperationID       string `cbor:"3,keyasint"`
	DeviceID          string `cbor:"4,keyasint"`
	PreviousVersion   uint64 `cbor:"5,keyasint"`
	PreviousRecord    uint64 `cbor:"6,keyasint"`
	CredentialVersion uint64 `cbor:"7,keyasint"`
}

type deviceRotationStatementDTO struct {
	Version           uint64            `cbor:"1,keyasint"`
	Body              deviceRotationDTO `cbor:"2,keyasint"`
	PreviousPublicKey []byte            `cbor:"3,keyasint"`
	PublicKey         []byte            `cbor:"4,keyasint"`
	OwnerCommandHash  []byte            `cbor:"5,keyasint"`
}

type rotationResolutionDTO struct {
	Version           uint64 `cbor:"1,keyasint"`
	InstanceID        string `cbor:"2,keyasint"`
	OperationID       string `cbor:"3,keyasint"`
	TargetWalletID    string `cbor:"4,keyasint"`
	TargetOperationID string `cbor:"5,keyasint"`
	Kind              string `cbor:"6,keyasint"`
	BodyHash          []byte `cbor:"7,keyasint"`
}

func deviceRotationWire(v identitymodel.DeviceRotationBody) deviceRotationDTO {
	return deviceRotationDTO{1, string(v.InstanceID), string(v.OperationID), v.DeviceID, uint64(v.ExpectedCredentialVersion), uint64(v.ExpectedRecordVersion), uint64(v.ExpectedCredentialVersion + 1)}
}

func (c *Codec) EncodeOwnerRotationBody(v identitymodel.OwnerRotationBody) ([]byte, error) {
	if e := c.ready(); e != nil {
		return nil, e
	}
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return encodeDTO(c, ownerRotationDTO{1, string(v.InstanceID), string(v.OperationID), uint64(v.ExpectedCredentialVersion), uint64(v.ExpectedRecordVersion), uint64(v.ExpectedCredentialVersion + 1), v.PublicKey[:]})
}

func (c *Codec) HashOwnerRotationBody(v identitymodel.OwnerRotationBody) (identitymodel.MessageDigest, error) {
	b, e := c.EncodeOwnerRotationBody(v)
	if e != nil {
		return identitymodel.MessageDigest{}, e
	}
	return hashCanonical(identitymodel.DomainOwnerRotationBody, b), nil
}

func (c *Codec) EncodeAgentRotationBody(v identitymodel.AgentRotationBody) ([]byte, error) {
	if e := c.ready(); e != nil {
		return nil, e
	}
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return encodeDTO(c, agentRotationDTO{1, string(v.Wallet.InstanceID), string(v.Wallet.WalletID), string(v.OperationID), v.AgentID, uint64(v.ExpectedCredentialVersion), uint64(v.ExpectedRecordVersion), uint64(v.ExpectedBindingVersion), uint64(v.ExpectedCredentialVersion + 1), uint64(v.ExpectedBindingVersion + 1), v.PublicKey[:], slices.Clone(v.Scopes)})
}

func (c *Codec) HashAgentRotationBody(v identitymodel.AgentRotationBody) (identitymodel.MessageDigest, error) {
	b, e := c.EncodeAgentRotationBody(v)
	if e != nil {
		return identitymodel.MessageDigest{}, e
	}
	return hashCanonical(identitymodel.DomainAgentRotationBody, b), nil
}

func (c *Codec) EncodeDeviceRotationBody(v identitymodel.DeviceRotationBody) ([]byte, error) {
	if e := c.ready(); e != nil {
		return nil, e
	}
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return encodeDTO(c, deviceRotationWire(v))
}

func (c *Codec) HashDeviceRotationBody(v identitymodel.DeviceRotationBody) (identitymodel.MessageDigest, error) {
	b, e := c.EncodeDeviceRotationBody(v)
	if e != nil {
		return identitymodel.MessageDigest{}, e
	}
	return hashCanonical(identitymodel.DomainDeviceRotationBody, b), nil
}

func (c *Codec) EncodeDeviceRotationStatement(v identitymodel.DeviceRotationStatement) ([]byte, error) {
	if e := c.ready(); e != nil {
		return nil, e
	}
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return encodeDTO(c, deviceRotationStatementDTO{1, deviceRotationWire(v.Body), v.PreviousPublicKey[:], v.PublicKey[:], v.OwnerCommandHash[:]})
}

func (c *Codec) HashDeviceRotationStatement(v identitymodel.DeviceRotationStatement) (identitymodel.MessageDigest, error) {
	b, e := c.EncodeDeviceRotationStatement(v)
	if e != nil {
		return identitymodel.MessageDigest{}, e
	}
	return hashCanonical(identitymodel.DomainDeviceRotationStatement, b), nil
}

func (c *Codec) EncodeRotationResolutionBody(v identitymodel.RotationResolutionBody) ([]byte, error) {
	if e := c.ready(); e != nil {
		return nil, e
	}
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return encodeDTO(c, rotationResolutionDTO{1, string(v.InstanceID), string(v.OperationID), string(v.Target.Scope.WalletID), string(v.Target.OperationID), string(v.Kind), v.BodyHash[:]})
}

func (c *Codec) HashRotationResolutionBody(v identitymodel.RotationResolutionBody) (identitymodel.MessageDigest, error) {
	b, e := c.EncodeRotationResolutionBody(v)
	if e != nil {
		return identitymodel.MessageDigest{}, e
	}
	return hashCanonical(identitymodel.DomainRotationResolutionBody, b), nil
}
