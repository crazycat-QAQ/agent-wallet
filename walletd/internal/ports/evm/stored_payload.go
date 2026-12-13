package evm

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Public verification only. This cannot sign or return a runtime capability.
type StoredPayloadVerifier interface {
	VerifyStored(context.Context, model.TransactionPlan, [33]byte, [65]byte, []byte) (model.TransactionHash, error)
}
