package mpcsession

import (
	"context"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Coordinate a single local execution. The admission CAS commits before the
// protocol can generate material, send a frame or observe an inbound message.
func (g *Gate) Run(ctx context.Context, pid string, opened m.Record, io mpc.MessageIO, handler mpc.Protocol) (result mpc.Result, err error) {
	if g == nil || ctx == nil || handler == nil || io == nil || opened.State != m.Authenticated {
		return result, core.ErrInvalidArgument
	}
	if err = g.trust.CheckMPCLive(ctx, opened.Descriptor); err != nil {
		return result, err
	}
	running, err := g.advance(ctx, pid, opened.Descriptor.Scope.SessionID, m.Authenticated, m.Running, func(r m.Record) error {
		if r != opened {
			return core.ErrVersionConflict
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	recorded := false
	defer func() {
		if !recorded {
			recovery, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = g.uncertain(recovery, opened, m.ProtocolUnknown)
			result = mpc.Result{}
			if recover() != nil {
				err = core.ErrInvalidTransition
			}
		}
	}()
	if err = ctx.Err(); err != nil {
		return mpc.Result{}, err
	}
	result, err = handler.Execute(ctx, running.Descriptor, io)
	if err != nil {
		op.SignFailure(ctx, op.Protocol, err)
		return mpc.Result{}, core.ErrInvalidTransition
	}
	if err = ctx.Err(); err != nil {
		return mpc.Result{}, err
	}
	if !result.Valid() {
		return mpc.Result{}, core.ErrInvalidTransition
	}
	failure := m.NoFailure
	if result.State == m.Aborted {
		failure = m.ProtocolAborted
	}
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		now := identity.MessageTime(g.now().UnixMilli())
		next, e := running.Advance(result.State, failure, result.Evidence, now)
		if e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(tx.Context(), running, next)
	})
	recorded = err == nil
	return result, err
}
