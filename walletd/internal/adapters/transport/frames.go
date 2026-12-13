package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
)

// One bounded reader and writer per authenticated socket. Only the verified
// envelope layer may publish these bytes to a protocol handler.
const queueDepth = 4
const idleTimeout = 30 * time.Second
const writeTimeout = 5 * time.Second
const pingInterval = 10 * time.Second

var errQueueFull = errors.New("MPC_QUEUE_FULL")
var errPeerEnded = errors.New("MPC_PEER_CLOSED")

const drainTimeout = 5 * time.Second

var errTransport = errors.New("MPC_CONNECTION_LOST")

type frameSocket interface {
	SetReadLimit(int64)
	Read(context.Context) (websocket.MessageType, []byte, error)
	Write(context.Context, websocket.MessageType, []byte) error
	Ping(context.Context) error
}
type outgoing struct {
	data        []byte
	beforeWrite func(context.Context) error
	result      chan error
}
type framePump struct {
	// Native CMP can spend a data-idle window in synchronous local work. Its
	// peer-response deadline belongs to Receive. Zero uses socket-level idle.
	receiveTimeout time.Duration
	peerEnd        chan struct{}
	socket         frameSocket
	ctx            context.Context
	stop           context.CancelCauseFunc
	in             chan []byte
	out            chan outgoing
	mu             sync.Mutex // synchronizes publication with the final queue drain
	closed         bool
	done           chan struct{}
}

func startFrames(parent context.Context, s frameSocket, receiveTimeout time.Duration) *framePump {
	ctx, stop := context.WithCancelCause(parent)
	p := &framePump{receiveTimeout: receiveTimeout, socket: s, ctx: ctx, stop: stop, in: make(chan []byte, queueDepth), out: make(chan outgoing, queueDepth), done: make(chan struct{}), peerEnd: make(chan struct{})}
	s.SetReadLimit(m.MaxEnvelopeBytes)
	var workers sync.WaitGroup
	workers.Add(3)
	go func() { defer workers.Done(); p.readLoop() }()
	go func() { defer workers.Done(); p.writeLoop() }()
	go func() { defer workers.Done(); p.pingLoop() }()
	go func() {
		workers.Wait()
		p.mu.Lock()
		p.closed = true
	drain:
		for {
			select {
			case b := <-p.in:
				clear(b)
			default:
				break drain
			}
		}
		for len(p.out) > 0 {
			job := <-p.out
			clear(job.data)
			job.result <- context.Cause(ctx)
		}
		p.mu.Unlock()
		close(p.done)
	}()
	return p
}

// Preserve the fault category; every read failure terminates this socket.
func readFailure(e error) error {
	if errors.Is(e, websocket.ErrMessageTooBig) || websocket.CloseStatus(e) != -1 {
		return core.ErrInvalidMessageEncoding
	}
	var network net.Error
	if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) || errors.Is(e, net.ErrClosed) || errors.As(e, &network) || errors.Is(e, context.DeadlineExceeded) || errors.Is(e, context.Canceled) {
		return errTransport
	}
	return core.ErrInvalidMessageEncoding
}
func (p *framePump) readFrame() (websocket.MessageType, []byte, error) {
	if p.receiveTimeout > 0 {
		return p.socket.Read(p.ctx)
	}
	ctx, cancel := context.WithTimeout(p.ctx, idleTimeout)
	defer cancel()
	return p.socket.Read(ctx)
}

// A valid last frame can precede a normal Close while the other party is
// still checking its signature or encrypting its candidate. Peer EOF ends IO;
// only locally verified evidence can finish the protocol. The original hard
// deadline bounds this final work even if an authenticated peer never returns.
func normalCloseWindow(ctx context.Context, receiveWait time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok && receiveWait > 0 {
		return time.Until(deadline)
	}
	return drainTimeout
}
func (p *framePump) readLoop() {
	for p.ctx.Err() == nil {
		kind, data, err := p.readFrame()
		if err != nil {
			clear(data)
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure && p.ctx.Err() == nil {
				// A normal Close may follow the final frame in the same TCP flight.
				// Let the live handler consume already queued data and commit evidence.
				close(p.peerEnd)
				timer := time.NewTimer(normalCloseWindow(p.ctx, p.receiveTimeout))
				defer timer.Stop()
				select {
				case <-p.ctx.Done():
				case <-timer.C:
					p.stop(errPeerEnded)
				}
				return
			}
			if p.ctx.Err() == nil {
				op.SignFailure(p.ctx, op.FrameRead, err)
			}
			p.stop(readFailure(err))
			return
		}
		if kind != websocket.MessageBinary || len(data) == 0 || len(data) > m.MaxEnvelopeBytes {
			clear(data)
			p.stop(core.ErrInvalidMessageEncoding)
			return
		}
		p.mu.Lock()
		select {
		case p.in <- data:
			p.mu.Unlock()
		default:
			p.mu.Unlock()
			clear(data)
			p.stop(errQueueFull)
			return
		}
	}
}
func (p *framePump) writeLoop() {
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.peerEnd:
			return
		case job := <-p.out:
			call, cancel := context.WithTimeout(p.ctx, writeTimeout)
			err := call.Err()
			if err == nil && job.beforeWrite != nil {
				err = job.beforeWrite(call)
			}
			if err == nil {
				if writeErr := p.socket.Write(call, websocket.MessageBinary, job.data); writeErr != nil {
					op.SignFailure(call, op.FrameWrite, writeErr)
					err = errTransport
				}
			} else {
				op.SignFailure(call, op.FrameWrite, err)
			}
			cancel()
			clear(job.data)
			if err != nil {
				p.stop(err)
			}
			job.result <- err
			if err != nil {
				return
			}
		}
	}
}
func (p *framePump) pingLoop() {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.peerEnd:
			return
		case <-ticker.C:
			call, cancel := context.WithTimeout(p.ctx, writeTimeout)
			err := p.socket.Ping(call)
			if err != nil && p.ctx.Err() == nil && websocket.CloseStatus(err) == -1 {
				select {
				case <-p.peerEnd:
				default:
					op.SignFailure(call, op.FramePing, err)
				}
			}
			cancel()
			if err != nil {
				// The reader owns RFC close classification and will first publish
				// any binary frame preceding the Close in the same TCP flight.
				if websocket.CloseStatus(err) != -1 {
					return
				}
				select {
				case <-p.peerEnd:
				default:
					p.stop(readFailure(err))
				}
				return
			}
		}
	}
}

// Takes ownership even on rejection. A successful write is not a peer receipt.
func (p *framePump) send(ctx context.Context, data []byte, beforeWrite func(context.Context) error) error {
	if ctx == nil || len(data) == 0 || len(data) > m.MaxEnvelopeBytes {
		clear(data)
		return core.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		clear(data)
		return err
	}
	job := outgoing{data, beforeWrite, make(chan error, 1)}
	p.mu.Lock()
	if p.closed || p.ctx.Err() != nil {
		p.mu.Unlock()
		clear(data)
		return context.Cause(p.ctx)
	}
	select {
	case p.out <- job:
		p.mu.Unlock()
	default:
		p.mu.Unlock()
		clear(data)
		p.stop(errQueueFull)
		return errQueueFull
	}
	select {
	case <-p.peerEnd:
		return errPeerEnded
	case err := <-job.result:
		return err
	case <-ctx.Done():
		p.stop(errTransport)
		return ctx.Err()
	case <-p.ctx.Done():
		return context.Cause(p.ctx)
	}
}
func (p *framePump) receive(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, core.ErrInvalidArgument
	}
	var timeout <-chan time.Time
	if p.receiveTimeout > 0 {
		timer := time.NewTimer(p.receiveTimeout)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-timeout:
		op.SignFailure(ctx, op.FrameRead, context.DeadlineExceeded)
		p.stop(errTransport)
		return nil, errTransport
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.ctx.Done():
		return nil, context.Cause(p.ctx)
	case <-p.peerEnd:
		select {
		case data := <-p.in:
			if p.ctx.Err() != nil {
				clear(data)
				return nil, context.Cause(p.ctx)
			}
			return data, nil
		default:
			return nil, errPeerEnded
		}
	case data := <-p.in:
		if p.ctx.Err() != nil {
			clear(data)
			return nil, context.Cause(p.ctx)
		}
		return data, nil
	}
}
