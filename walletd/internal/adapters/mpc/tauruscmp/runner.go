package tauruscmp

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
)

// NewMultiHandler and Accept synchronously produce all currently available
// output. Drain it before receiving exactly one envelope. A speculative reader
// could consume the next CREATE_READY frame on the same socket after Keygen.
func (x *execution) drive(ctx context.Context, wire mpc.MessageIO) (interface{}, error) {
	seen := make(map[string]bool)
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		select {
		case msg, ok := <-x.outgoing:
			if !ok {
				value, e := x.handler.Result()
				if e != nil || value == nil {
					return nil, core.ErrInvalidTransition
				}
				if x.descriptor.Scope.Operation.Kind == m.Sign {
					op.SignRound(ctx, 5)
				}
				return value, nil
			}
			if msg == nil {
				return nil, core.ErrInvalidMessageEncoding
			}
			x.retained = append(x.retained, msg)
			if e := x.send(ctx, wire, msg); e != nil {
				return nil, e
			}
			continue
		default:
		}
		env, e := wire.Receive(ctx)
		if e != nil {
			env.Destroy()
			op.SignFailure(ctx, op.FrameRead, e)
			return nil, ioFailure(ctx)
		}
		messageID := env.Header.MessageID
		msg, e := x.inbound(env)
		env.Destroy()
		if e != nil {
			return nil, e
		}
		// The handler retains inbound messages for later broadcast hashes.
		// Cleanup belongs to this execution, including validation failures.
		x.retained = append(x.retained, msg)
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if seen[messageID] || !x.handler.CanAccept(msg) {
			return nil, core.ErrScopeMismatch
		}
		seen[messageID] = true
		x.handler.Accept(msg)
	}
}

func (x *execution) send(ctx context.Context, wire mpc.MessageIO, msg *protocol.Message) error {
	round, raw, e := x.outbound(msg)
	if e != nil {
		return e
	}
	defer clear(raw)
	if e = ctx.Err(); e != nil {
		return e
	}
	// A message for round N is produced by finalizing local round N-1.
	if x.descriptor.Scope.Operation.Kind == m.Sign && round.Number > 1 {
		op.SignRound(ctx, round.Number-1)
	}
	// In the pinned CMP Sign protocol round4.Finalize emits SigmaShare in
	// the round-5 broadcast. This is the only path from Handler to MessageIO.
	if x.descriptor.Scope.Operation.Kind == m.Sign && x.self == coordinate(x.descriptor.Policy.PartyID) && round.Number == 5 {
		if !round.Broadcast || x.attemptedFinalShare || x.beforeFinalShare == nil {
			return core.ErrAuthorizationDenied
		}
		x.attemptedFinalShare = true
		if e = x.beforeFinalShare(ctx); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
	}
	if e = wire.Send(ctx, round, raw); e != nil {
		op.SignFailure(ctx, op.FrameWrite, e)
		return ioFailure(ctx)
	}
	return nil
}
func ioFailure(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return core.ErrInvalidTransition
}
