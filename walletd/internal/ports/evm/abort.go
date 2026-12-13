package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type AbortCodec interface {
	EncodeAbort(model.AbortBody) ([]byte, error)
	DecodeAbort([]byte) (model.AbortBody, error)
	HashAbort(model.AbortBody) (identity.MessageDigest, error)
}
