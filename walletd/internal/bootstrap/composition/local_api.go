//go:build linux || darwin

package composition

import (
	"context"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"time"
)

// The command owns/drains this transport before closing the borrowed node.
func NewLocalAPI(ctx context.Context, n *LocalNode, cfg config.Config) (*api.Server, error) {
	routes, e := localRoutes(n, cfg)
	if e != nil {
		return nil, e
	}
	ops := nodeOperations(n.store, cfg, n.IdentityReady, n.limits)
	ops.Metrics = n.limits.Metrics
	return api.Start(ctx, api.Options{Admission: n.limits, Operations: ops, SocketPath: cfg.ListenAddress, DevelopmentMode: cfg.DevelopmentMode, AIUID: cfg.AIUID, GroupID: cfg.SocketGroupID, RequestTimeout: 30 * time.Second}, n.IdentityReady, routes)
}

func localRoutes(n *LocalNode, cfg config.Config) (api.Routes, error) {
	if n == nil || n.closed.Load() || cfg.NodeRole != core.RoleLocal || cfg.InstanceID != n.instance {
		return api.Routes{}, core.ErrScopeMismatch
	}
	c, e := canonical.NewManagementCodec()
	if e != nil {
		return api.Routes{}, e
	}
	id, e := canonical.New()
	if e != nil {
		return api.Routes{}, e
	}
	p, e := canonical.NewPolicyManifestCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e := api.NewManagementRoutes(n.management, c, id, p)
	if e != nil {
		return api.Routes{}, e
	}
	dc, e := canonical.NewAddressDerivationCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewDerivationRoutes(routes, n.management, dc, id)
	if e != nil {
		return api.Routes{}, e
	}
	ic, e := canonical.NewEVMIntentCodec()
	if e != nil {
		return api.Routes{}, e
	}
	cc, e := canonical.NewEVMConfirmationCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewTransactionRoutes(routes, n.management, ic, cc, id)
	if e != nil {
		return api.Routes{}, e
	}
	reads, e := canonical.NewPayloadReadCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewPayloadRoutes(routes, n.management, reads, id)
	if e != nil {
		return api.Routes{}, e
	}
	queries, e := canonical.NewQueryCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewQueryRoutes(routes, n.management, queries, id)
	if e != nil {
		return api.Routes{}, e
	}
	bc, e := canonical.NewBroadcastReportCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewBroadcastRoutes(routes, n.management, bc, id)
	if e != nil {
		return api.Routes{}, e
	}
	rc, e := canonical.NewReconcileRequestCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewReconcileRoutes(routes, n.management, rc, id)
	if e != nil {
		return api.Routes{}, e
	}
	variants, e := canonical.NewReplacementCodec()
	if e != nil {
		return api.Routes{}, e
	}
	aborts, e := canonical.NewEVMAbortCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewVariantRoutes(routes, n.management, variants, aborts, cc, reads, id)
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewOwnerTransactionRoutes(routes, n.management, queries, id)
	if e != nil {
		return api.Routes{}, e
	}
	routes, e = api.NewOwnerRepairReconcileRoutes(routes, n.management, rc, id)
	if e != nil {
		return api.Routes{}, e
	}
	pairCodec, e := canonical.NewPairingCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes.Admin, e = api.NewPairingAdminRoutes(routes.Admin, n.management, pairCodec, pairCodec, id)
	if e != nil {
		return api.Routes{}, e
	}
	peerCodec, e := canonical.NewPeeringCodec()
	if e != nil {
		return api.Routes{}, e
	}
	routes.Admin, e = api.NewPeerAdminRoutes(routes.Admin, n.management, peerCodec, id)
	if e != nil {
		return api.Routes{}, e
	}
	routes.Admin, e = api.NewDeviceRotationAdminRoutes(routes.Admin, n.management, id)
	if e != nil {
		return api.Routes{}, e
	}
	routes.Admin, e = recoveryAdmin(routes.Admin, n.store, n.keys, cfg, c, id, n.walletReady)
	if e != nil {
		return api.Routes{}, e
	}
	routes.Admin = api.DeviceRecoveryRoutes(routes.Admin, n.management.TaskParticipant(), id, peerCodec, id)
	routes.Admin = api.ProtectorRoutes(routes.Admin, n.management.TaskParticipant(), core.RoleLocal, c, id, nil)
	routes.Admin = api.BindingOwnerRoutes(routes.Admin, n.management, id)
	agent := withClientStorageAdmission(api.BindingAgentRoutes(routes.Agent, n.management, c))
	routes.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent.ServeHTTP(w, r.WithContext(identityadapter.WithAgentSignatureScope(r.Context())))
	})
	return routes, nil
}

func NewAgentHTTPS(ctx context.Context, n *LocalNode, cfg config.Config) (*ownerhttps.Server, error) {
	o := cfg.AgentHTTPS
	if o.ClientCAFile == "" || o.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	routes, e := localRoutes(n, cfg)
	if e != nil {
		return nil, e
	}
	handler := api.AgentHTTPSHandler(n.IdentityReady, cfg.DevelopmentMode, routes.Agent)
	return ownerhttps.Start(ctx, o.ListenAddress, o.CertificateFile, o.PrivateKeyFile, o.ClientCAFile, api.RequestAdmission(handler, n.limits, false))
}

// Independent clients may wait for a foreground writer before their transaction starts.
func withClientStorageAdmission(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(storage.PeerAdmission(r.Context())))
	})
}

func (n *LocalNode) StopNew() <-chan struct{} { return n.limits.StopNew() }
