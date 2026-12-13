package composition

import (
	"context"
	"fmt"
	ops "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/operations"
	pairingapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	management "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	reconciliation "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	replacement "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type localEVM struct {
	reader    *chainadapter.ReadOnlyRPCClient
	prepare   *transaction.EVMPreparer
	replace   *replacement.Service
	reconcile *reconciliation.Service
}

// LocalNode borrows the lifecycle owner's existing Store and ONE KeyRuntime.
// Concrete factories, clocks and algorithms remain private. Close stops owned
// transports only; command drains keys and closes the Store afterwards.
type LocalNode struct {
	limits      *ops.Limits
	environment string
	store       storage.UnitOfWork
	pairings    *pairingapp.Sessions
	keys        *keyruntime.KeyRuntime
	management  *management.Service
	instance    core.InstanceID
	candidates  *wallet.LocalHDCandidates
	backups     *wallet.LocalHDBackups
	readiness   *wallet.LocalHDBackupReadiness
	addresses   *address.Allocation
	activation  *keyruntime.PolicyActivations
	policy      *policy.EVMPolicyEngine
	quota       *quota.Service
	confirm     *transaction.EVMConfirmer
	abort       *transaction.EVMAborter
	broadcast   *transaction.EVMBroadcastReporter
	evm         map[chain.Selection]*localEVM
	closed      atomic.Bool
	taskWorker  *workers.Registry
	once        sync.Once
}

func NewLocalNode(ctx context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config) (*LocalNode, error) {
	return NewLocalNodeWithLifetime(ctx, ctx, store, keys, cfg)
}

// Startup checks may have a shorter deadline than the worker owned by the node.
func NewLocalNodeWithLifetime(ctx, life context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config) (*LocalNode, error) {
	return newLocalNode(ctx, life, store, keys, cfg, time.Now, time.Now)
}

func newLocalNode(ctx, life context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, admissionClock, pairingClock func() time.Time) (out *LocalNode, err error) {
	if life == nil || ctx == nil || store == nil || keys == nil || !cfg.InstanceID.Valid() || cfg.NodeRole != core.RoleLocal || !core.ValidToken(cfg.Environment, core.MaxEnvironmentBytes) || cfg.MinimumOwnerVersion == 0 || len(cfg.EVMRPCProfiles) > 16 {
		return nil, core.ErrInvalidArgument
	}
	limits, limitErr := ops.ConfiguredLimits(cfg.ResourceLimits, cfg.Logger, admissionClock)
	if limitErr != nil {
		return nil, limitErr
	}
	life = op.With(life, limits)
	seen := map[chain.Selection]bool{}
	for _, p := range cfg.EVMRPCProfiles {
		if p.Validate() != nil || seen[p.Selection] {
			return nil, config.ErrInvalidConfig
		}
		seen[p.Selection] = true
	}
	if cfg.EVMPreparation != nil && (cfg.EVMPreparation.Validate() != nil || len(cfg.EVMRPCProfiles) == 0) {
		return nil, config.ErrInvalidConfig
	}
	err = store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		m, e := tx.Instances().Get(tx.Context(), cfg.InstanceID)
		if e != nil {
			return e
		}
		if m.NodeRole != core.RoleLocal || m.Environment != cfg.Environment || m.State != core.InstanceInitialized || m.OwnerPublicKeyVersion < uint64(cfg.MinimumOwnerVersion) {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	id, err := keys.InspectIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if id.Device.InstanceID != cfg.InstanceID || id.Device.NodeRole != core.RoleLocal || id.Device.Environment != cfg.Environment {
		return nil, core.ErrScopeMismatch
	}
	n := &LocalNode{limits: limits, environment: cfg.Environment, store: store, keys: keys, instance: cfg.InstanceID, evm: map[chain.Selection]*localEVM{}}
	defer func() {
		if err != nil {
			n.Close()
			out = nil
		}
	}()
	if n.candidates, err = newLocalHDCandidates(keys); err != nil {
		return nil, err
	}
	if n.backups, err = newLocalHDBackups(keys); err != nil {
		return nil, err
	}
	if n.readiness, err = newLocalHDBackupReadiness(keys); err != nil {
		return nil, err
	}
	if n.addresses, err = newAddressDerivation(keys); err != nil {
		return nil, err
	}
	if n.activation, err = newPolicyActivationService(keys); err != nil {
		return nil, err
	}
	if n.policy, err = newEVMPolicyEngine(store); err != nil {
		return nil, err
	}
	if n.quota, err = newQuotaService(store, keys, evm.RegisteredNetworks(cfg.EVMRPCProfiles)); err != nil {
		return nil, err
	}
	n.pairings, err = newPairingSessionsWithClock(store, keys, cfg, pairingClock)
	if err != nil {
		return nil, err
	}
	if n.confirm, err = newMPCEVMTransactionConfirmer(store, cfg.InstanceID, n.pairings.MPCTransactionAgent); err != nil {
		return nil, err
	}
	if n.abort, err = newEVMTransactionAborter(store, cfg.InstanceID, n.pairings.MPCTransactionAgent); err != nil {
		return nil, err
	}
	if n.broadcast, err = newEVMTransactionReporter(store, cfg.InstanceID, n.pairings.MPCTransactionAgent); err != nil {
		return nil, err
	}
	for _, p := range cfg.EVMRPCProfiles {
		c := &localEVM{}
		if c.reader, err = chainadapter.NewReadOnlyRPC(ctx, p); err != nil {
			return nil, err
		}
		n.evm[p.Selection] = c // Owned immediately, including partial failure cleanup.
		if cfg.EVMPreparation != nil {
			if c.prepare, err = newMPCEVMPreparerWithRPC(store, cfg.InstanceID, c.reader, cfg.EVMPreparation.Fees, cfg.EVMPreparation.MaxOutstanding, n.pairings.MPCTransactionAgent, evm.DefaultPrepareLifetime); err != nil {
				return nil, err
			}
		}
		if c.replace, err = newEVMReplacements(store, keys, cfg.InstanceID, c.reader, n.pairings, evm.RegisteredNetworks(cfg.EVMRPCProfiles)); err != nil {
			return nil, err
		}
		if c.reconcile, err = newEVMReconciler(store, keys, c.reader, p); err != nil {
			return nil, err
		}
	}
	if n.management, err = newManagement(store, n, cfg); err != nil {
		return nil, err
	}
	svc, e := newEventOutbox()
	if e != nil {
		return nil, e
	}
	specs := []workers.Worker{workers.Events(store, svc, cfg.InstanceID, cfg.Environment, cfg.NodeRole)}
	if len(n.evm) > 0 {
		specs = append(specs, workers.Quota("local-finality", n.management.PendingFinality, n.management.PollFinality))
	}
	if len(cfg.PeerEndpoints) > 0 {
		handler, e := newWalletTaskTransport(store, n.management, cfg, n.management.TaskParticipant().Keygen())
		if e != nil {
			return nil, e
		}
		sign, e := newMPCSignProtocol(keys, n.management.TaskParticipant(), cfg.NodeRole)
		if e != nil {
			return nil, e
		}
		handler.UseSignProtocol(sign)
		if err = installLocalPeerClient(n, cfg, handler.Gate(), sign); err != nil {
			return nil, err
		}
		specs = append(specs, workers.LocalTasks(n.management.TaskParticipant(), handler, store, cfg.InstanceID)...)
		specs = append(specs, workers.AuditMirror(n.management.TaskParticipant()))
	} else if err = installLocalPeerClient(n, cfg, nil, nil); err != nil {
		return nil, err
	}
	specs = append(specs, maintenanceWorkers(store, keys, cfg, nil)...)
	n.taskWorker, err = startNodeWorkers(life, store, cfg, specs)
	if err != nil {
		return nil, err
	}
	return n, nil
}

// IdentityReady reports only the instance lease, never wallet readiness or
// private key/lease material. The minimal status endpoint consumes this view.
func (n *LocalNode) IdentityReady(ctx context.Context) (bool, error) {
	if n == nil || n.closed.Load() {
		return false, core.ErrKeyRuntimeClosed
	}
	if ctx == nil {
		return false, core.ErrInvalidArgument
	}
	if _, err := n.keys.InspectIdentity(ctx); err != nil {
		return false, err
	}
	s, err := n.keys.InstanceLocker().Status(ctx, n.instance)
	return s.Unlocked, err
}

func (n *LocalNode) Close() {
	if n == nil {
		return
	}
	n.once.Do(func() {
		n.closed.Store(true)
		if n.taskWorker != nil {
			n.taskWorker.Close()
		}
		for _, c := range n.evm {
			c.reader.Close()
		}
	})
}
func (*LocalNode) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED LOCAL NODE]")) }
func (*LocalNode) LogValue() slog.Value         { return slog.StringValue("[REDACTED LOCAL NODE]") }
func (*LocalNode) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*LocalNode) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }
