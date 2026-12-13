package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type ConfirmationCodec interface {
	EncodeConfirmation(model.ConfirmBody) ([]byte, error)
	DecodeConfirmation([]byte) (model.ConfirmBody, error)
	HashConfirmation(model.ConfirmBody) (identity.MessageDigest, error)
}
