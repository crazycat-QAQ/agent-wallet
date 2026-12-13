package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	signatures "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func newEVMTransactionAborter(store storage.UnitOfWork, id core.InstanceID, resolve auth.MPCAgentResolver) (*transaction.EVMAborter, error) {
	codec, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := signatures.New(codec)
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: id, NodeRole: core.RoleLocal, MPCTransactionAgent: resolve}
	a, e := auth.NewAuthenticators(store, codec, sig, opts)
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
	body, e := canonical.NewEVMAbortCodec()
	if e != nil {
		return nil, e
	}
	return transaction.NewEVMAborter(transaction.EVMAbortDependencies{Store: store, Agent: a, Owner: a, Authorize: authorize, Replay: replay, Codec: body, Now: func() time.Time { return time.Now().UTC() }})
}
