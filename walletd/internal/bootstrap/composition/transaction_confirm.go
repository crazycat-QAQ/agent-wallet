package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	signatures "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Fixed local public-proof composition; no RPC, key runtime, signer or broadcast.
func newEVMTransactionConfirmer(store storage.UnitOfWork, id core.InstanceID) (*transaction.EVMConfirmer, error) {
	return newMPCEVMTransactionConfirmer(store, id, nil)
}
func newMPCEVMTransactionConfirmer(store storage.UnitOfWork, id core.InstanceID, resolve auth.MPCAgentResolver) (*transaction.EVMConfirmer, error) {
	c, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := signatures.New(c)
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: id, NodeRole: core.RoleLocal, MPCTransactionAgent: resolve}
	a, e := auth.NewAuthenticators(store, c, sig, opts)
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
	cc, e := canonical.NewEVMConfirmationCodec()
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
	return transaction.NewEVMConfirmer(transaction.EVMConfirmDependencies{MPCTransactionAgent: transaction.AgentResolver(resolve), Store: store, Authenticate: a, Authorize: authorize, Replay: replay, Confirmations: cc, Intents: ic, Plans: pc, Native: chainadapter.NativeTransferCodec{}, ERC20: chainadapter.ERC20TransferCodec{}, Contract: chainadapter.TrustedContractCallCodec{}, Signatures: sig, Capabilities: localhd.KeyCapabilities(), Now: func() time.Time { return time.Now().UTC() }})
}
