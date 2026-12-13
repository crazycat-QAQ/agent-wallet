package composition

import (
	"context"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	ops "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"log/slog"
	"sync/atomic"
	"time"
)

// PolicyNode borrows the command's ONE runtime/store. Its dependency graph has
// no LocalHD candidate, Agent route, EVM preparer, nonce allocator or signer.
type PolicyNode struct {
	limits          *ops.Limits
	readinessConfig config.Config
	peerServer      atomic.Pointer[peertls.Server]
	quotaWorker     *workers.Registry
	closeReaders    func()
	store           storage.UnitOfWork
	keys            *keyruntime.KeyRuntime
	management      *pairing.Service
	instance        core.InstanceID
	environment     string
	closed          atomic.Bool
}

func NewPolicyNode(ctx context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config) (*PolicyNode, error) {
	return NewPolicyNodeWithLifetime(ctx, ctx, store, keys, cfg)
}
func NewPolicyNodeWithLifetime(ctx, life context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config) (*PolicyNode, error) {
	return newPolicyNode(ctx, life, store, keys, cfg, time.Now)
}

func newPolicyNode(ctx, life context.Context, store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, pairingClock func() time.Time) (*PolicyNode, error) {
	if ctx == nil || life == nil || store == nil || keys == nil || cfg.NodeRole != core.RolePolicy || !cfg.InstanceID.Valid() || !core.ValidToken(cfg.Environment, core.MaxEnvironmentBytes) || cfg.MinimumOwnerVersion == 0 || cfg.EVMPreparation != nil {
		return nil, core.ErrInvalidArgument
	}
	e := store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		m, e := tx.Instances().Get(tx.Context(), cfg.InstanceID)
		if e != nil {
			return e
		}
		if m.NodeRole != core.RolePolicy || m.Environment != cfg.Environment || m.State != core.InstanceInitialized || m.OwnerPublicKeyVersion < uint64(cfg.MinimumOwnerVersion) {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	id, e := keys.InspectIdentity(ctx)
	if e != nil {
		return nil, e
	}
	if id.Device.InstanceID != cfg.InstanceID || id.Device.NodeRole != core.RolePolicy || id.Device.Environment != cfg.Environment {
		return nil, core.ErrScopeMismatch
	}
	a, e := NewAuthenticators(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	az, e := NewAPIAuthorizer(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	r, e := NewReplayGuard(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	c, e := canonical.NewManagementCodec()
	if e != nil {
		return nil, e
	}
	sessions, e := newPairingSessionsWithClock(store, keys, cfg, pairingClock)
	if e != nil {
		return nil, e
	}
	m, e := pairing.New(pairing.Dependencies{Sessions: sessions, Instance: cfg.InstanceID, Environment: cfg.Environment, Authenticate: a, Authorize: az, Replay: r, Codec: c, Locker: keys.InstanceLocker()})
	if e != nil {
		return nil, e
	}
	limits, limitErr := ops.ConfiguredLimits(cfg.ResourceLimits, cfg.Logger, time.Now)
	if limitErr != nil {
		return nil, limitErr
	}
	life = op.With(life, limits)
	worker, closeReaders, e := startPolicyQuota(life, store, cfg, m.TaskParticipant(), maintenanceWorkers(store, keys, cfg, m.TaskParticipant().ReconcileRecovery)...)
	if e != nil {
		return nil, e
	}
	return &PolicyNode{limits: limits, readinessConfig: cfg, quotaWorker: worker, closeReaders: closeReaders, store: store, keys: keys, management: m, instance: cfg.InstanceID, environment: cfg.Environment}, nil
}
func (n *PolicyNode) IdentityReady(ctx context.Context) (bool, error) {
	if n == nil || n.closed.Load() {
		return false, core.ErrKeyRuntimeClosed
	}
	if ctx == nil {
		return false, core.ErrInvalidArgument
	}
	if _, e := n.keys.InspectIdentity(ctx); e != nil {
		return false, e
	}
	s, e := n.keys.InstanceLocker().Status(ctx, n.instance)
	return s.Unlocked, e
}
func (n *PolicyNode) Close() {
	if n != nil && n.closed.CompareAndSwap(false, true) && n.quotaWorker != nil {
		n.quotaWorker.Close()
		n.closeReaders()
	}
}
func (*PolicyNode) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED POLICY NODE]")) }
func (*PolicyNode) LogValue() slog.Value         { return slog.StringValue("[REDACTED POLICY NODE]") }
func (*PolicyNode) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*PolicyNode) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }
