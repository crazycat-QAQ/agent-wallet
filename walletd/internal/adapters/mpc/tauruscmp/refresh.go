package tauruscmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

type refresher struct {
	role      core.NodeRole
	configs   mpc.ConfigSource
	authorize func(context.Context, m.Descriptor) error
	sourceID  string
	stage     mpc.StageCandidate
}

// Stage persists a candidate only. Activating it needs the later backup and
// bilateral READY/COMMIT workflow. No production Owner refresh endpoint is installed here.
func NewRefresh(role core.NodeRole, configs mpc.ConfigSource, authorize func(context.Context, m.Descriptor) error, stage mpc.StageCandidate) (mpc.Protocol, error) {
	if !role.Valid() || configs == nil || authorize == nil || stage == nil {
		return nil, core.ErrInvalidArgument
	}
	return &refresher{role: role, configs: configs, authorize: authorize, stage: stage}, nil
}
func (g *refresher) Execute(c context.Context, d m.Descriptor, w mpc.MessageIO) (mpc.Result, error) {
	if c == nil || w == nil || d.Validate() != nil || d.Scope.Operation.Kind != m.Refresh {
		return mpc.Result{}, core.ErrScopeMismatch
	}
	if e := d.ValidateAt(identity.MessageTime(time.Now().UnixMilli())); e != nil {
		return mpc.Result{}, e
	}
	c, cancel := context.WithDeadline(c, time.UnixMilli(int64(d.ExpiresAt)))
	defer cancel()
	if e := g.authorize(c, d); e != nil {
		return mpc.Result{}, e
	}
	var candidate secret.SecretBytes
	defer func() { candidate.Destroy() }()
	var next mpc.ConfigInfo
	source := d.Scope.Operation.OldActiveConfigID
	if g.sourceID != "" {
		source = g.sourceID
	}
	e := withActive(c, d, g.role, source, g.configs, func(ctx context.Context, s session, root *cmp.Config, old mpc.ConfigInfo) error {
		x, e := startExecution(ctx, s, func(pl *pool.Pool) protocol.StartFunc { return cmp.Refresh(root, pl) })
		if e != nil {
			return e
		}
		defer x.release()
		value, e := x.drive(ctx, w)
		if e != nil {
			return e
		}
		cfg, ok := value.(*cmp.Config)
		if !ok || cfg == nil || !bytes.Equal(cfg.ChainKey, root.ChainKey) {
			return core.ErrScopeMismatch
		}
		candidate, next, e = encodeConfig(ctx, old.Scope, cfg)
		if e != nil {
			return e
		}
		if next.RootPublicKey != old.RootPublicKey || next.ChainKeyHash != old.ChainKeyHash || next.ConfigID == old.ConfigID || next.OwnPublicShare == old.OwnPublicShare {
			return core.ErrScopeMismatch
		}
		return ctx.Err()
	})
	if e != nil {
		return mpc.Result{}, e
	}
	if e = g.authorize(c, d); e != nil {
		return mpc.Result{}, e
	}
	if e = g.stage(c, d, next, candidate); e != nil {
		return mpc.Result{}, e
	}
	if e = c.Err(); e != nil {
		return mpc.Result{}, e
	}
	return mpc.Result{State: m.Completed, Evidence: next.ConfigID}, nil
}

func NewHistoricalRefresh(role core.NodeRole, id identity.MessageDigest, configs mpc.ConfigSource, authorize func(context.Context, m.Descriptor) error, stage mpc.StageCandidate) (mpc.Protocol, error) {
	v, e := NewRefresh(role, configs, authorize, stage)
	if e != nil {
		return nil, e
	}
	v.(*refresher).sourceID = hex.EncodeToString(id[:])
	return v, nil
}
