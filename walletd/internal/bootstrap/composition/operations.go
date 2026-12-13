package composition

import (
	"context"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/buildinfo"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"sync"
	"time"
)

func nodeOperations(db storage.UnitOfWork, cfg config.Config, identity api.StatusSource, limits *operations.Limits) *api.Operations {
	h := operations.Health{Store: db, Instance: cfg.InstanceID, Role: cfg.NodeRole, Identity: identity}
	return &api.Operations{Ready: func(ctx context.Context) bool { return !limits.Stopping() && h.Ready(ctx) }, Storage: h.Storage, Version: buildinfo.CurrentBuildInfo().Version}
}
func checkRPC(ctx context.Context, r *adapter.ReadOnlyRPCClient, selection chain.Selection) bool {
	v, e := r.ChainID(ctx)
	id, _ := evm.ParseUint256(selection.Chain.Reference)
	return e == nil && v == id
}
func (n *LocalNode) walletReady(ctx context.Context, ref core.WalletRef) string {
	ctx, stop := context.WithTimeout(storage.PeerAdmission(ctx), 3*time.Second)
	defer stop()
	var mode core.WalletMode
	var chains []chain.Selection
	e := n.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		w, e := tx.Wallets().Get(c, ref)
		if e != nil {
			return e
		}
		mode = w.Mode
		if mode == core.WalletMPC2of2 {
			return nil
		}
		if w.Mode != core.WalletLocalHD || w.State != core.WalletActive {
			return core.ErrWalletLocked
		}
		if e = tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RoleLocal); e != nil {
			return e
		}
		record, e := tx.Policies().GetCurrent(c, ref)
		if e != nil {
			return e
		}
		fields := record.Signed.Manifest.Fields()
		agent, e := tx.Identity().GetActiveAgent(c, ref)
		if e != nil {
			return e
		}
		if !fields.Agent.MatchesCredential(agent) || !slices.Contains(agent.Scopes, "transaction.prepare") || !slices.Contains(agent.Scopes, "transaction.confirm") {
			return core.ErrAuthorizationDenied
		}
		ms := time.Now().UnixMilli()
		if ms < int64(fields.NotBefore) || ms >= int64(fields.ExpiresAt) {
			return core.ErrAuthorizationDenied
		}
		for _, rule := range fields.Rules.EVM {
			runtime := n.evm[rule.Selection]
			if runtime == nil || runtime.prepare == nil {
				continue
			}
			net := runtime.reader.Network()
			if (net == (evm.Network{}) || net.Decimals == rule.NativeMetadata.Decimals) && net.CheckNewContract(rule.Selection, rule.FeeContract) == nil {
				chains = append(chains, rule.Selection)
			}
		}
		_, e = tx.Journal().Head(c, audit.Chain{Environment: n.environment, Wallet: ref, Actor: core.RoleLocal})
		if e != nil {
			return e
		}
		_, e = tx.Quota().Snapshot(c, quota.Scope{Wallet: ref, Environment: n.environment})
		return e
	})
	if e != nil {
		return "WALLET_NOT_READY"
	}
	if mode == core.WalletMPC2of2 {
		return n.management.TaskParticipant().ProbeWallet(ctx, ref)
	}
	lock, e := n.keys.WalletLocker().Status(ctx, ref)
	if e != nil || !lock.Unlocked {
		return "WALLET_LOCKED"
	}
	for _, sel := range chains {
		c := n.evm[sel]
		if checkRPC(ctx, c.reader, sel) {
			return "READY"
		}
	}
	return "RPC_UNAVAILABLE"
}
func (n *PolicyNode) walletReady(ctx context.Context, ref core.WalletRef) string {
	ctx, stop := context.WithTimeout(storage.PeerAdmission(ctx), 3*time.Second)
	defer stop()
	base := nodeOperations(n.store, n.readinessConfig, n.IdentityReady, n.limits)
	if !n.peerServing(ctx) || !base.Ready(ctx) {
		return "NODE_NOT_READY"
	}
	return n.management.TaskParticipant().ProbeWallet(ctx, ref)
}

func profileReady(ctx context.Context, p evm.RPCSettings) bool {
	client, err := adapter.NewReadOnlyRPC(ctx, p)
	if err != nil {
		return false
	}
	defer client.Close()
	return checkRPC(ctx, client, p.Selection)
}

func profilesReady(ctx context.Context, cfg config.Config) bool {
	for _, p := range cfg.EVMRPCProfiles {
		if !profileReady(ctx, p) {
			return false
		}
	}
	return len(cfg.EVMRPCProfiles) > 0
}

// At most MaxPolicyChains trusted profiles can match. Probe them in parallel
// so that a slow optional route does not consume the other routes' deadline.
func walletRPCs(ctx context.Context, cfg config.Config, allowed []chain.Selection) []chain.Selection {
	if len(allowed) == 0 || cfg.NodeRole == core.RoleLocal && cfg.EVMPreparation == nil {
		return nil
	}
	child, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	available := make([]bool, len(cfg.EVMRPCProfiles))
	var wg sync.WaitGroup
	for i, p := range cfg.EVMRPCProfiles {
		// The wallet policy and registered fee contract already filtered allowed.
		if slices.Contains(allowed, p.Selection) {
			wg.Go(func() { available[i] = profileReady(child, p) })
		}
	}
	wg.Wait()
	var ready []chain.Selection
	for i, ok := range available {
		if ok {
			ready = append(ready, cfg.EVMRPCProfiles[i].Selection)
		}
	}
	return ready
}

func (n *PolicyNode) peerServing(context.Context) bool {
	server := n.peerServer.Load()
	return server != nil && server.Serving()
}

func (n *PolicyNode) ops(cfg config.Config) *api.Operations {
	ops := nodeOperations(n.store, cfg, n.IdentityReady, n.limits)
	ops.Metrics = n.limits.Metrics
	base := ops.Ready
	ops.Peer = n.peerServing
	ops.Ready = func(c context.Context) bool { return base(c) && n.peerServing(c) && profilesReady(c, cfg) }
	return ops
}

func (n *PolicyNode) StopNew() <-chan struct{} { return n.limits.StopNew() }
