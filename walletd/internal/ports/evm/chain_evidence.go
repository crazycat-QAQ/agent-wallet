package evm

import (
	"context"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Configured endpoint/limits are constructor dependencies, never query fields.
// No generic Call, URL, raw receipt ingestion, signing or broadcast capability.
type ReadOnlyRPC interface {
	Selection() chain.Selection
	ChainID(context.Context) (evm.Uint256, error)
	Header(context.Context, evm.BlockRequest) (evm.BlockHeader, error)
	Account(context.Context, evm.Address, uint64) (evm.AccountState, error)
	Block(context.Context, uint64) (evm.ObservedBlock, error)
	Transaction(context.Context, evm.TransactionHash) (evm.ObservedTransaction, bool, error)
	Receipt(context.Context, evm.TransactionHash) (evm.TransactionReceipt, bool, error)
}
type ChainEvidenceVerifier interface {
	Verify(context.Context, evm.EvidenceQuery) (evm.ChainEvidence, error)
}
