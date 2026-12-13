package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// IntentCodec is the explicit bounded transaction.prepare.v1 body commitment.
// It preserves the existing Agent envelope and EVM Plan encodings unchanged.
type IntentCodec interface {
	EncodeIntent(model.TransactionIntent) ([]byte, error)
	DecodeIntent([]byte) (model.TransactionIntent, error)
	HashIntent(model.TransactionIntent) (identity.MessageDigest, error)
}
