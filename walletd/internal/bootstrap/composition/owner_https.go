//go:build linux || darwin

package composition

import (
	"context"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
)

type ownerTaskHost interface {
	TaskParticipant() *pairing.TaskParticipant
	api.PairingActions
	api.PeerControls
}

func ownerHTTPS(ctx context.Context, o config.OwnerHTTPS, host ownerTaskHost, local bool) (*ownerhttps.Server, error) {
	if e := o.Validate(); e != nil {
		return nil, e
	}
	pc, e := canonicalcbor.NewPairingCodec()
	if e != nil {
		return nil, e
	}
	id, e := canonicalcbor.New()
	if e != nil {
		return nil, e
	}
	peers, e := canonicalcbor.NewPeeringCodec()
	if e != nil {
		return nil, e
	}
	bodies, e := canonicalcbor.NewManagementCodec()
	if e != nil {
		return nil, e
	}
	policies, e := canonicalcbor.NewPolicyManifestCodec()
	if e != nil {
		return nil, e
	}
	h, e := api.NewRemoteOwnerRoutes(host, pc, peers, id, bodies, policies, local)
	if e != nil {
		return nil, e
	}
	if local {
		s, ok := host.(interface {
			api.OwnerTransactionReader
			api.VariantActions
		})
		if !ok {
			return nil, core.ErrInvalidArgument
		}
		queries, e := canonicalcbor.NewQueryCodec()
		if e != nil {
			return nil, e
		}
		variants, e := canonicalcbor.NewReplacementCodec()
		if e != nil {
			return nil, e
		}
		h, e = api.RemoteCancelRoutes(h, s, queries, variants, id)
		if e != nil {
			return nil, e
		}
	}
	role := core.RolePolicy
	if local {
		role = core.RoleLocal
	}
	reader, _ := host.(interface {
		RemoteLookup(context.Context, []byte, identity.SignedOwnerCommand) (m.OperationReceipt, error)
	})
	h = api.ProtectorRoutes(h, host.TaskParticipant(), role, bodies, id, reader)
	h = api.RemoteDeviceRecoveryRoutes(h, host.TaskParticipant(), id, peers, id, role)
	h = api.RemoteBackupChecks(h, host.TaskParticipant(), bodies, id)
	return ownerhttps.Start(ctx, o.ListenAddress, o.CertificateFile, o.PrivateKeyFile, o.ClientCAFile, api.RequestAdmission(withClientStorageAdmission(h), op.From(ctx), true))
}
func (n *LocalNode) StartOwnerHTTPS(ctx context.Context, o config.OwnerHTTPS) (*ownerhttps.Server, error) {
	if n == nil || n.closed.Load() {
		return nil, core.ErrKeyRuntimeClosed
	}
	return ownerHTTPS(op.With(ctx, n.limits), o, n.management, true)
}
func (n *PolicyNode) StartOwnerHTTPS(ctx context.Context, o config.OwnerHTTPS) (*ownerhttps.Server, error) {
	if n == nil || n.closed.Load() {
		return nil, core.ErrKeyRuntimeClosed
	}
	return ownerHTTPS(op.With(ctx, n.limits), o, n.management, false)
}

func (n *LocalNode) InstallStartupLease(ctx context.Context, l secret.InstanceUnlockLease) error {
	return n.management.InstallStartupLease(ctx, l)
}
func (n *PolicyNode) InstallStartupLease(ctx context.Context, l secret.InstanceUnlockLease) error {
	return n.management.InstallStartupLease(ctx, l)
}
