package storage

import (
	"context"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

// All results are provisional until the enclosing UOW commits successfully.
// No method accepts a lease, private Handle or SDK type. V1 supports Local HD/EVM.
type AddressRepository interface {
	Get(context.Context, address.Ref) (address.Record, error)
	GetByOperation(context.Context, core.InstanceID, core.OperationID) (address.Record, error)
	FindByAddress(context.Context, core.InstanceID, chain.Ref, string) (address.Record, error)
	List(context.Context, core.WalletRef, model.PageRequest) ([]address.Record, error)
	ListChain(context.Context, core.WalletRef, chain.Ref, model.PageRequest) ([]address.Record, error)
	Cursor(context.Context, address.Scope) (address.Cursor, error)
	// Create verifies parents/root and expected cursor, inserts the immutable
	// outcome and advances the cursor atomically. It never releases old ownership.
	Create(context.Context, address.Cursor, address.Record) error
}
