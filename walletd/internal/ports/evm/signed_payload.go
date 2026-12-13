package evm

import (
	"context"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// SignedPayloadCodec produces deterministic owned bytes/hash output from typed
// internal material after full verification. Verify distrusts public constructors
// and earlier successful checks. No free Raw Tx/hash signing, network, receipt,
// RPC Broadcast or implicit resign/retry/authority behavior belongs to this port.
type SignedPayloadCodec interface {
	BuildSignedPayload(context.Context, model.TransactionPlan, model.AssembledTransaction) (model.SignedPayload, error)
	VerifySignedPayload(context.Context, model.TransactionPlan, model.SignedPayload) error
}
