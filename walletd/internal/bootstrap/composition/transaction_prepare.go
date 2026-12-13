package composition

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Fixed local/internal composition. RPC and exact fee/resource parameters are
// server configuration; routes, Confirm, Policy/Quota and signing are later.
func newEVMTransactionPreparer(ctx context.Context, store storage.UnitOfWork, id core.InstanceID, rpcSettings evm.RPCSettings, fees evm.PrepareFeeSchedule, maxOutstanding uint64) (*transaction.EVMPreparer, func(), error) {
	reader, e := chainadapter.NewReadOnlyRPC(ctx, rpcSettings)
	if e != nil {
		return nil, nil, e
	}
	service, e := newEVMPreparerWithRPC(store, id, reader, fees, maxOutstanding)
	if e != nil {
		reader.Close()
		return nil, nil, e
	}
	return service, reader.Close, nil
}

func newEVMPreparerWithRPC(store storage.UnitOfWork, id core.InstanceID, reader transaction.NonceRPC, fees evm.PrepareFeeSchedule, maxOutstanding uint64) (*transaction.EVMPreparer, error) {
	return newMPCEVMPreparerWithRPC(store, id, reader, fees, maxOutstanding, nil, evm.DefaultPrepareLifetime)
}
func newMPCEVMPreparerWithRPC(store storage.UnitOfWork, id core.InstanceID, reader transaction.NonceRPC, fees evm.PrepareFeeSchedule, maxOutstanding uint64, resolve auth.MPCAgentResolver, lifetime time.Duration) (*transaction.EVMPreparer, error) {
	codec, e := canonical.New()
	if e != nil {
		return nil, e
	}
	signatures, e := identityadapter.New(codec)
	if e != nil {
		return nil, e
	}
	ic, e := canonical.NewEVMIntentCodec()
	if e != nil {
		return nil, e
	}
	pc, e := canonical.NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: id, NodeRole: core.RoleLocal, MPCTransactionAgent: resolve}
	authenticate, e := auth.NewAuthenticators(store, codec, signatures, opts)
	if e != nil {
		return nil, e
	}
	authorize, e := auth.NewAPIAuthorizer(store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := auth.NewReplayGuard(store, opts)
	if e != nil {
		return nil, e
	}
	estimator, _ := reader.(transaction.FeeEstimator)
	var network evm.Network
	if configured, ok := reader.(interface{ Network() evm.Network }); ok {
		network = configured.Network()
	}
	service, e := transaction.NewEVMPreparer(transaction.EVMPrepareDependencies{Estimator: estimator, Network: network, MPCTransactionAgent: transaction.AgentResolver(resolve), Store: store, Authenticate: authenticate, Authorize: authorize, Replay: replay, RPC: reader, Intents: ic, Plans: pc, Native: chainadapter.NativeTransferCodec{}, ERC20: chainadapter.ERC20TransferCodec{}, Contract: chainadapter.TrustedContractCallCodec{}, Signatures: signatures, Capabilities: localhd.KeyCapabilities(), Fees: fees, MaxOutstanding: maxOutstanding, Lifetime: lifetime, Now: func() time.Time { return time.Now().UTC() }})
	if e != nil {
		return nil, e
	}
	return service, nil
}
