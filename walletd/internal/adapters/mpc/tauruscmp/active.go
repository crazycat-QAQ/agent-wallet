package tauruscmp

import (
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	"sync/atomic"
	"time"
)

func withActive(ctx context.Context, d m.Descriptor, role core.NodeRole, config string, source mpc.ConfigSource, run func(context.Context, session, *cmp.Config, mpc.ConfigInfo) error) (err error) {
	if ctx == nil || source == nil {
		return core.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = d.ValidateAt(identity.MessageTime(time.Now().UnixMilli())); err != nil {
		return err
	}
	s, err := newSession(d, role)
	if err != nil {
		return err
	}
	scope, err := mpc.ConfigScopeFor(d, role)
	if err != nil {
		return err
	}
	var id identity.MessageDigest
	if len(config) != 64 {
		return core.ErrScopeMismatch
	}
	if _, err = hex.Decode(id[:], []byte(config)); err != nil || id == (identity.MessageDigest{}) || hex.EncodeToString(id[:]) != config {
		return core.ErrScopeMismatch
	}
	host := scope.LocalInstance
	if role == core.RolePolicy {
		host = scope.PolicyInstance
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(int64(d.ExpiresAt)))
	defer cancel()
	defer func() {
		if recover() != nil {
			err = core.ErrInvalidTransition
		}
	}()
	var calls atomic.Uint32
	var succeeded atomic.Bool
	err = source(ctx, core.WalletRef{InstanceID: host, WalletID: scope.WalletID}, id, func(c context.Context, actual mpc.ConfigScope, readID identity.MessageDigest, blob secret.SecretBytes) error {
		if calls.Add(1) != 1 || c == nil {
			return core.ErrInvalidTransition
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := c.Err(); e != nil {
			return e
		}
		// Both the descriptor deadline and the actual share lease bound the run.
		life, stop := context.WithDeadline(c, time.UnixMilli(int64(d.ExpiresAt)))
		defer stop()
		detach := context.AfterFunc(ctx, stop)
		defer detach()
		if actual != scope || readID != id {
			return core.ErrScopeMismatch
		}
		_, err := withConfig(life, scope, blob, func(cfg *cmp.Config, info mpc.ConfigInfo) error {
			if info.ConfigID != id {
				return core.ErrScopeMismatch
			}
			return run(life, s, cfg, info)
		})
		if err == nil {
			succeeded.Store(true)
		}
		return err
	})
	if err != nil {
		return err
	}
	if calls.Load() != 1 || !succeeded.Load() {
		return core.ErrInvalidTransition
	}
	return ctx.Err()
}
