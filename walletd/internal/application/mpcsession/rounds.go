package mpcsession

import (
	"context"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Retry only contention before the callback starts. A callback or uncertain
// commit (including a message receipt) is never automatically executed again.
func (g *Gate) localTx(ctx context.Context, fn func(storage.TxPorts) error) error {
	for {
		entered := false
		e := g.store.WithinTransaction(ctx, func(tx storage.TxPorts) error { entered = true; return fn(tx) })
		if entered || e != core.ErrTransactionInUse {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}
func (g *Gate) checkRound(ctx context.Context, pid string, owned m.Record, h m.Header, inbound, consume bool) (fresh bool, err error) {
	if e := g.trust.CheckMPCLive(ctx, owned.Descriptor); e != nil {
		return false, e
	}
	role := g.role
	if inbound {
		if role == core.RoleLocal {
			role = core.RolePolicy
		} else {
			role = core.RoleLocal
		}
	}
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		s, e := tx.MPCSessions().Get(call, h.Scope.SessionID)
		if e != nil {
			return e
		}
		now := identity.MessageTime(g.now().UnixMilli())
		if s.Record.State != m.Running || s.Record.Descriptor != owned.Descriptor || s.Record.DescriptorHash != owned.DescriptorHash || now < s.Record.UpdatedAt || now >= s.Until {
			return core.ErrInvalidTransition
		}
		if e = s.Record.Descriptor.ValidateHeader(h, role, now); e != nil {
			return e
		}
		if e = g.trust.CheckMPCBinding(call, tx, pid, s.Record.Descriptor); e != nil {
			return e
		}
		if e = g.auth.AuthorizeMPC(call, tx, s.Record.Descriptor); e != nil {
			return e
		}
		now = identity.MessageTime(g.now().UnixMilli())
		if now >= s.Until || now < s.Record.UpdatedAt {
			return core.ErrAuthenticationExpired
		}
		if e = s.Record.Descriptor.ValidateHeader(h, role, now); e != nil {
			return e
		}
		if e = call.Err(); e != nil {
			return e
		}
		if consume {
			fresh, e = tx.MPCSessions().Consume(call, h, now)
			return e
		}
		fresh = true
		return nil
	})
	return fresh && err == nil, err
}
func (g *Gate) SealRound(ctx context.Context, pid string, owned m.Record, round m.Round, payload []byte) (m.Envelope, error) {
	d := owned.Descriptor
	sender := d.Local.Sender()
	if g.role == core.RolePolicy {
		sender = d.Policy.Sender()
	}
	hash, e := g.codec.HashMPCPayload(payload)
	if e != nil {
		return m.Envelope{}, e
	}
	now := identity.MessageTime(g.now().UnixMilli())
	h := m.Header{Scope: d.Scope, Sender: sender, Round: round.Number, MessageType: round.Type, MessageID: round.ID, Broadcast: round.Broadcast, PayloadHash: hash, PayloadBytes: uint64(len(payload)), IssuedAt: now, ExpiresAt: min(d.ExpiresAt, now+m.MaxMessageLifetimeMillis)}
	if _, e = g.checkRound(ctx, pid, owned, h, false, false); e != nil {
		return m.Envelope{}, e
	}
	return g.trust.SignMPCRound(ctx, pid, h, payload)
}
func (g *Gate) Outbound(ctx context.Context, pid string, r m.Record, h m.Header) error {
	fresh, e := g.checkRound(ctx, pid, r, h, false, true)
	if e != nil {
		return e
	}
	if !fresh {
		return core.ErrAlreadyExists
	}
	return nil
}
func (g *Gate) Inbound(ctx context.Context, pid string, r m.Record, raw []byte) (m.Envelope, bool, error) {
	var zero m.Envelope
	env, e := g.codec.DecodeMPCEnvelope(raw)
	if e != nil {
		return zero, false, e
	}
	remote := r.Descriptor.Policy
	if g.role == core.RolePolicy {
		remote = r.Descriptor.Local
	}
	if e = r.Descriptor.ValidateHeader(env.Header, remote.Device.Role, identity.MessageTime(g.now().UnixMilli())); e == nil {
		e = g.rounds.VerifyMPCEnvelope(ctx, remote.Device.Key.PublicKey, env)
	}
	if e != nil {
		env.Destroy()
		return zero, false, e
	}
	fresh, e := g.checkRound(ctx, pid, r, env.Header, true, true)
	if e != nil || !fresh {
		env.Destroy()
		return zero, false, e
	}
	return env, true, nil
}
func (g *Gate) EncodeRound(env m.Envelope) ([]byte, error) { return g.codec.EncodeMPCEnvelope(env) }
