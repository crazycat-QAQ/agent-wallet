package composition

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
)

func NewPolicyPeerAPI(ctx context.Context, n *PolicyNode, cfg config.Config) (*peertls.Server, error) {
	if n == nil || n.closed.Load() || cfg.NodeRole != core.RolePolicy || cfg.InstanceID != n.instance || cfg.Environment != n.environment || config.ValidatePeerConfig(cfg) != nil {
		return nil, core.ErrScopeMismatch
	}
	c, e := canonical.NewPeeringCodec()
	if e != nil {
		return nil, e
	}
	id, e := canonical.New()
	if e != nil {
		return nil, e
	}
	handler, e := newWalletTaskTransport(n.store, n.management, cfg, n.management.TaskParticipant().Keygen())
	if e != nil {
		return nil, e
	}
	sign, e := newMPCSignProtocol(n.keys, n.management.TaskParticipant(), cfg.NodeRole)
	if e != nil {
		return nil, e
	}
	handler.UseSignProtocol(sign)
	s, e := peertls.StartWithMPC(op.With(ctx, n.limits), cfg.PeerListenAddress, n.management, c, id, handler)
	if e == nil {
		n.peerServer.Store(s)
	}
	return s, e
}
func installLocalPeerClient(n *LocalNode, cfg config.Config, gate *app.Gate, sign mpc.Protocol) error {
	if len(cfg.PeerEndpoints) == 0 {
		return nil
	}
	if cfg.NodeRole != core.RoleLocal {
		return core.ErrInvalidArgument
	}
	c, e := canonical.NewPeeringCodec()
	if e != nil {
		return e
	}
	id, e := canonical.New()
	if e != nil {
		return e
	}
	client, e := transport.NewSigningClient(cfg.PeerEndpoints, n.management, c, id)
	if e != nil {
		return e
	}
	if gate != nil && sign != nil {
		if e = client.EnableSign(gate, n.management.TaskParticipant(), sign); e != nil {
			return e
		}
	}
	return n.management.InstallPeerCaller(client)
}
