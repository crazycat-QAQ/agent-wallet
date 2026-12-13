package canonicalcbor

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

var _ protocolports.InstanceInitIntentCodec = (*Codec)(nil)

type instanceInitIntentDTO struct {
	Version                uint64 `cbor:"1,keyasint"`
	InstanceID             string `cbor:"2,keyasint"`
	OperationID            string `cbor:"3,keyasint"`
	NodeRole               string `cbor:"4,keyasint"`
	Environment            string `cbor:"5,keyasint"`
	OwnerPublicKey         []byte `cbor:"6,keyasint"`
	OwnerCredentialVersion uint64 `cbor:"7,keyasint"`
}

func (c *Codec) EncodeInstanceInitIntent(v identitymodel.InstanceInitIntent) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return encodeDTO(c, instanceInitIntentDTO{1, string(v.InstanceID), string(v.OperationID), string(v.NodeRole), v.Environment, v.OwnerPublicKey[:], 1})
}

func (c *Codec) HashInstanceInitIntent(v identitymodel.InstanceInitIntent) (identitymodel.MessageDigest, error) {
	b, err := c.EncodeInstanceInitIntent(v)
	if err != nil {
		return identitymodel.MessageDigest{}, err
	}
	return hashCanonical(identitymodel.DomainInstanceInitIntent, b), nil
}
