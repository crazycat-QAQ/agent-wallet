package composition

import (
	"context"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Internal fixed wiring for the future Prepare flow. Role/active root/address
// checks remain inside the service. No Agent-selected RPC endpoint or route.
func newEVMNonceCoordinator(ctx context.Context, store storage.UnitOfWork, settings evm.RPCSettings) (*app.EVMNonceCoordinator, func(), error) {
	reader, e := adapter.NewReadOnlyRPC(ctx, settings)
	if e != nil {
		return nil, nil, e
	}
	coordinator, e := app.NewEVMNonceCoordinator(store, reader, func() time.Time { return time.Now().UTC() })
	if e != nil {
		reader.Close()
		return nil, nil, e
	}
	return coordinator, reader.Close, nil
}
