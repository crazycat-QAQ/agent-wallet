package evm

import (
	"context"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// SignatureAssembler handles internal typed artifacts only. Assembly verifies
// its encoded output before publishing it; Verify decodes bounded Type-2 bytes
// and compares every field, signature, digest and sender with the full Plan.
// Constructors/earlier success are not capabilities. There is no free Raw Tx or
// hash signing API, private key, fee/nonce allocation, RPC or broadcast method.
// Current authorization/confirmation/lease/Gate remain the caller's obligation.
type SignatureAssembler interface {
	Assemble(context.Context, model.TransactionPlan, model.TransactionSignature) (model.AssembledTransaction, error)
	Verify(context.Context, model.TransactionPlan, model.AssembledTransaction) error
}
