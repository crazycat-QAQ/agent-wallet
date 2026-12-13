package transport

import (
	"context"
	"sync"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
)

// No raw network write/read escapes the verified session. Limit in-flight
// callers before copying or signing large payloads.
func (io *protocolIO) Send(ctx context.Context, round m.Round, payload []byte) (err error) {
	call, done, e := io.borrow(ctx)
	if e != nil {
		return e
	}
	defer done()
	defer io.stopOnError(&err)
	if len(payload) > m.MaxPayloadBytes {
		return core.ErrInvalidArgument
	}
	c := io.conn
	p := c.frames
	select {
	case c.sendSlots <- struct{}{}:
		defer func() { <-c.sendSlots }()
	default:
		return errQueueFull
	}
	env, e := c.gate.SealRound(call, c.pair, c.record, round, payload)
	if e != nil {
		return e
	}
	defer env.Destroy()
	raw, e := c.gate.EncodeRound(env)
	if e != nil {
		return e
	}
	h := env.Header
	return p.send(call, raw, func(write context.Context) error { return c.gate.Outbound(write, c.pair, c.record, h) })
}
func (io *protocolIO) Receive(ctx context.Context) (zero m.Envelope, err error) {
	call, done, e := io.borrow(ctx)
	if e != nil {
		return zero, e
	}
	defer done()
	defer io.stopOnError(&err)
	c := io.conn
	p := c.frames
	if !c.receiveMu.TryLock() {
		return zero, core.ErrTransactionInUse
	}
	defer c.receiveMu.Unlock()
	for {
		raw, e := p.receive(call)
		if e != nil {
			return zero, e
		}
		env, fresh, e := c.gate.Inbound(call, c.pair, c.record, raw)
		clear(raw)
		if e != nil {
			return zero, e
		}
		if fresh {
			return env, nil
		}
	}
}

// Round IO belongs to one Execute invocation. A retained reference cannot
// publish after Execute returns. Outstanding work makes its result uncertain.
type protocolIO struct {
	conn      *Connection
	execution context.Context
	stop      context.CancelFunc
	mu        sync.RWMutex
}

// The original socket is the only delivery path. Latch a failed round before
// releasing its IO capability, even if a handler tries to ignore the error.
func (io *protocolIO) stopOnError(err *error) {
	if *err != nil {
		io.conn.frames.stop(*err)
	}
}

func (io *protocolIO) borrow(ctx context.Context) (context.Context, func(), error) {
	io.mu.RLock()
	if e := io.execution.Err(); e != nil {
		io.mu.RUnlock()
		return nil, nil, e
	}
	if ctx == nil {
		io.conn.frames.stop(core.ErrInvalidArgument)
		io.mu.RUnlock()
		return nil, nil, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		io.conn.frames.stop(e)
		io.mu.RUnlock()
		return nil, nil, e
	}
	call, cancel := context.WithCancel(io.execution)
	stop := context.AfterFunc(ctx, cancel)
	return call, func() { stop(); cancel(); io.mu.RUnlock() }, nil
}

type scopedExecution struct {
	handler mpc.Protocol
	io      *protocolIO
}

func (x scopedExecution) Execute(ctx context.Context, d m.Descriptor, _ mpc.MessageIO) (r mpc.Result, err error) {
	returned := false
	defer func() {
		quiet := x.io.mu.TryLock()
		x.io.stop()
		// Notify the other handler before waiting on local IO or SQLite. An
		// explicit protocol abort with evidence can still commit its result.
		if !returned || !quiet || err != nil || !r.Valid() {
			x.io.conn.frames.stop(core.ErrInvalidTransition)
		}
		if !quiet {
			x.io.mu.Lock()
			r, err = mpc.Result{}, core.ErrInvalidTransition
		}
		x.io.mu.Unlock()
	}()
	r, err = x.handler.Execute(ctx, d, x.io)
	returned = true
	return
}

func (c *Connection) Run(ctx context.Context, handler mpc.Protocol) (mpc.Result, error) {
	if ctx == nil || handler == nil {
		return mpc.Result{}, core.ErrInvalidArgument
	}
	call, cancel := context.WithCancel(c.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	if e := ctx.Err(); e != nil {
		return mpc.Result{}, e
	}
	if !c.started.CompareAndSwap(false, true) {
		return mpc.Result{}, core.ErrInvalidTransition
	}
	execution, revoke := context.WithCancel(call)
	defer revoke()
	io := &protocolIO{conn: c, execution: execution, stop: revoke}
	result, err := c.gate.Run(call, c.pair, c.record, io, scopedExecution{handler, io})
	if err == nil {
		c.ended.Store(true)
	}
	if err != nil || result.State != m.Completed {
		c.frames.stop(core.ErrInvalidTransition)
	}
	return result, err
}
