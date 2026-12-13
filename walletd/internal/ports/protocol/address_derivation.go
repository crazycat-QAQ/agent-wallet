package protocol

import (
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type AddressDerivationCodec interface {
	EncodeDerivation(address.DeriveBody) ([]byte, error)
	DecodeDerivation([]byte) (address.DeriveBody, error)
	HashDerivation(address.DeriveBody) (identity.MessageDigest, error)
}
