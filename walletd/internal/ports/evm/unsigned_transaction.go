package evm

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// EIP1559UnsignedCodec accepts typed, explicitly branched plans only. It does
// not accept Raw Tx/digest as an external signing request, select a transaction
// type, allocate nonce/fees, authorize/sign/recover a sender, or broadcast.
// Full original-Intent/source/current-state/confirmed-PlanHash/Gate checks remain
// separate. Unsigned output owns its bytes and preserves full business binding.
type EIP1559UnsignedCodec interface {
	BuildUnsigned(context.Context, model.TransactionPlan) (model.UnsignedTransaction, error)
	BuildSigningDigest(context.Context, model.TransactionPlan) (model.SigningDigest, error)
	// Verify a server-created public artifact against the exact full Plan. This
	// checks snapshot, serialization and digest; it is not arbitrary wire decoding.
	VerifyUnsigned(context.Context, model.TransactionPlan, model.UnsignedTransaction) error
}
