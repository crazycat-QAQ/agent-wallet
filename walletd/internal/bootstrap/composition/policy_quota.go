package composition

import (
	"context"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
)

func startPolicyQuota(ctx context.Context, store storage.UnitOfWork, cfg config.Config, node *pairing.TaskParticipant, extra ...workers.Worker) (*workers.Registry, func(), error) {
	verifiers := map[chain.Selection]ports.ChainEvidenceVerifier{}
	var readers []*adapter.ReadOnlyRPCClient
	closeReaders := func() {
		for _, r := range readers {
			r.Close()
		}
	}
	for _, p := range cfg.EVMRPCProfiles {
		if verifiers[p.Selection] != nil {
			closeReaders()
			return nil, nil, core.ErrInvalidArgument
		}
		r, e := adapter.NewReadOnlyRPC(ctx, p)
		if e != nil {
			closeReaders()
			return nil, nil, e
		}
		readers = append(readers, r)
		v, e := adapter.NewEvidenceVerifier(r, p)
		if e != nil {
			closeReaders()
			return nil, nil, e
		}
		verifiers[p.Selection] = v
	}
	w := workers.Quota("policy-finality", node.PendingQuota, func(c context.Context, ref job.JobRef) error { return node.PollPolicyQuota(c, ref, verifiers) })
	svc, e := newEventOutbox()
	if e != nil {
		closeReaders()
		return nil, nil, e
	}
	registry, e := startNodeWorkers(ctx, store, cfg, append(extra, w, workers.Events(store, svc, cfg.InstanceID, cfg.Environment, core.RolePolicy)))
	if e != nil {
		closeReaders()
		return nil, nil, e
	}
	return registry, closeReaders, nil
}
func recoveryEvidence(profiles []evm.RPCSettings) func(context.Context, chain.Selection) (ports.ChainEvidenceVerifier, func(), error) {
	return func(ctx context.Context, ref chain.Selection) (ports.ChainEvidenceVerifier, func(), error) {
		for _, settings := range profiles {
			if settings.Selection == ref {
				return newEVMChainEvidence(ctx, settings)
			}
		}
		return nil, nil, core.ErrAuthorizationUnavailable
	}
}
