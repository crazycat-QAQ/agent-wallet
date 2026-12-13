package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type QueryCodec interface {
	EncodeQuery(model.QueryBody) ([]byte, error)
	DecodeQuery([]byte) (model.QueryBody, error)
	HashQuery(model.QueryBody) (identity.MessageDigest, error)
}
