package evm

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// NativeTransferCodec validates business meaning independently of PlanCodec's
// byte encoding/hash. Preparation inputs are trusted server snapshots, not
// authenticated solely by having valid public shapes or matching public keys.
// No method selects nonce/fees, accesses secrets, proves DB ownership, authorizes
// a network/payment or signs. Full Prepare/Confirm/Gate integration is later.
type NativeTransferCodec interface {
	Canonicalize(context.Context, model.NativeTransferPreparation) (model.TransactionPlan, error)
	// Decode interprets an existing typed Plan, not arbitrary bytes/raw Ethereum
	// transactions. PlanCodec handles CBOR; EIP-1559 wire decoding is a later port.
	Decode(context.Context, model.TransactionPlan) (model.DecodedNativeTransfer, error)
	// Verify compares all fields to BOTH the original Intent and exact server
	// snapshots. Staying within Intent ceilings is insufficient for parameter edits.
	Verify(context.Context, model.NativeTransferPreparation, model.TransactionPlan) error
}
