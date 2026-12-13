package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type PayloadReadCodec interface {
	EncodePayloadRead(model.PayloadReadBody) ([]byte, error)
	DecodePayloadRead([]byte) (model.PayloadReadBody, error)
	HashPayloadRead(model.PayloadReadBody) (identity.MessageDigest, error)
}
