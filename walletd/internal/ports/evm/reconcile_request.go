package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type ReconcileRequestCodec interface {
	EncodeReconcile(model.ReconcileBody) ([]byte, error)
	DecodeReconcile([]byte) (model.ReconcileBody, error)
	HashReconcile(model.ReconcileBody) (identity.MessageDigest, error)
}
