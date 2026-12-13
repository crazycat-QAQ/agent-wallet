package tauruscmp

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"time"
)

type keygen struct {
	role  core.NodeRole
	stage mpc.StageCandidate
}

// NewKeygen constructs the session consumer, not an algorithm execution.
// The coordinator must persist RUNNING and the one-use grant before Execute.
// The installed creation service encrypts/stages each candidate before acknowledging it.
func NewKeygen(role core.NodeRole, stage mpc.StageCandidate) (mpc.Protocol, error) {
	if !role.Valid() || stage == nil {
		return nil, core.ErrInvalidArgument
	}
	return &keygen{role: role, stage: stage}, nil
}
func (g *keygen) Execute(parent context.Context, d m.Descriptor, wire mpc.MessageIO) (result mpc.Result, err error) {
	if parent == nil || wire == nil || d.Scope.Operation.Kind != m.Keygen {
		return result, core.ErrInvalidArgument
	}
	if e := parent.Err(); e != nil {
		return result, e
	}
	if e := d.ValidateAt(identity.MessageTime(time.Now().UnixMilli())); e != nil {
		return result, e
	}
	ctx, cancel := context.WithDeadline(parent, time.UnixMilli(int64(d.ExpiresAt)))
	defer cancel()
	// Upstream parsing and arithmetic operate on peer-controlled inputs. No
	// exception text, protocol result or secret can escape a failed execution.
	defer func() {
		if recover() != nil {
			result = mpc.Result{}
			err = core.ErrInvalidTransition
		}
	}()
	s, e := newSession(d, g.role)
	if e != nil {
		return result, e
	}
	x, e := startExecution(ctx, s, func(pl *pool.Pool) protocol.StartFunc {
		return cmp.Keygen(curve.Secp256k1{}, s.self, party.NewIDSlice([]party.ID{s.self, s.other}), 1, pl)
	})
	if e != nil {
		return result, e
	}
	defer x.release()
	value, e := x.drive(ctx, wire)
	if e != nil {
		return result, e
	}
	cfg, ok := value.(*cmp.Config)
	if !ok || cfg == nil {
		return result, core.ErrInvalidTransition
	}
	scope, e := mpc.ConfigScopeFor(d, g.role)
	if e != nil {
		return result, e
	}
	blob, info, e := encodeConfig(ctx, scope, cfg)
	if e != nil {
		return result, e
	}
	defer blob.Destroy()
	if e = ctx.Err(); e != nil {
		return result, e
	}
	if e = g.stage(ctx, d, info, blob); e != nil {
		return result, core.ErrWalletCreationUncertain
	}
	if e = ctx.Err(); e != nil {
		return result, e
	}
	return mpc.Result{State: m.Completed, Evidence: info.ConfigID}, nil
}
