//go:build linux || darwin

package composition

import (
	"context"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

func NewPolicyAPI(ctx context.Context, n *PolicyNode, cfg config.Config) (*api.Server, error) {
	if n == nil || n.closed.Load() || cfg.NodeRole != core.RolePolicy || cfg.InstanceID != n.instance || cfg.Environment != n.environment {
		return nil, core.ErrScopeMismatch
	}
	c, e := canonical.NewManagementCodec()
	if e != nil {
		return nil, e
	}
	id, e := canonical.New()
	if e != nil {
		return nil, e
	}
	h, e := api.NewInstanceAdminRoutes(n.management, c, id)
	if e != nil {
		return nil, e
	}
	pairCodec, e := canonical.NewPairingCodec()
	if e != nil {
		return nil, e
	}
	h, e = api.NewPairingAdminRoutes(h, n.management, pairCodec, pairCodec, id)
	if e != nil {
		return nil, e
	}
	peerCodec, e := canonical.NewPeeringCodec()
	if e != nil {
		return nil, e
	}
	h, e = api.NewPeerAdminRoutes(h, n.management, peerCodec, id)
	if e != nil {
		return nil, e
	}
	h, e = api.NewDeviceRotationAdminRoutes(h, n.management, id)
	if e != nil {
		return nil, e
	}
	h, e = recoveryAdmin(h, n.store, n.keys, cfg, c, id, n.walletReady)
	if e != nil {
		return nil, e
	}
	h = api.DeviceRecoveryRoutes(h, n.management.TaskParticipant(), id, peerCodec, id)
	h = api.ProtectorRoutes(h, n.management.TaskParticipant(), core.RolePolicy, c, id, nil)
	return api.StartPolicy(ctx, api.Options{Admission: n.limits, Operations: n.ops(cfg), SocketPath: cfg.ListenAddress, DevelopmentMode: cfg.DevelopmentMode, AIUID: cfg.AIUID, RequestTimeout: 30 * time.Second}, n.IdentityReady, h)
}
