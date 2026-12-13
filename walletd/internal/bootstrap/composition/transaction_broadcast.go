package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func newEVMTransactionReporter(store storage.UnitOfWork, id core.InstanceID, resolve auth.MPCAgentResolver) (*transaction.EVMBroadcastReporter, error) {
	c, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := crypt.New(c)
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: id, NodeRole: core.RoleLocal, MPCTransactionAgent: resolve}
	a, e := auth.NewAuthenticators(store, c, sig, opts)
	if e != nil {
		return nil, e
	}
	az, e := auth.NewAPIAuthorizer(store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := auth.NewReplayGuard(store, opts)
	if e != nil {
		return nil, e
	}
	bc, e := canonical.NewBroadcastReportCodec()
	if e != nil {
		return nil, e
	}
	return transaction.NewEVMBroadcastReporter(transaction.EVMBroadcastDependencies{Store: store, Authenticate: a, Authorize: az, Replay: replay, Codec: bc, Now: func() time.Time { return time.Now().UTC() }})
}
