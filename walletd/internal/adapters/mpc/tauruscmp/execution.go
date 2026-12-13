package tauruscmp

import (
	"context"
	"crypto/sha256"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// One owner drives one Handler synchronously, including all its mathematics.
// Taurus documents nil Pool as inline execution. The pinned Pool.Search can
// strand workers sending to ctrChanged after TearDown; do not share or launch
// upstream worker goroutines. Independent wallet sessions still run in parallel.
type execution struct {
	session
	handler             *protocol.MultiHandler
	outgoing            <-chan *protocol.Message
	retained            []*protocol.Message
	beforeFinalShare    func(context.Context) error
	attemptedFinalShare bool
}

func startExecution(ctx context.Context, s session, create func(*pool.Pool) protocol.StartFunc) (*execution, error) {
	if ctx == nil || create == nil {
		return nil, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	codec, e := canonicalcbor.NewMPCEnvelopeCodec()
	if e != nil {
		return nil, e
	}
	// Commit the complete immutable descriptor (including wallet, key, request
	// and unique S1); Taurus derives its own 64-byte SSID from this and its inputs.
	id, e := codec.HashDescriptor(s.descriptor)
	if e != nil {
		return nil, e
	}
	if s.signingBinding != ([32]byte{}) {
		h := sha256.New()
		h.Write([]byte("agent-wallet/cmp-sign-session/v1\x00"))
		h.Write(id[:])
		h.Write(s.signingBinding[:])
		copy(id[:], h.Sum(nil))
	}
	h, e := protocol.NewMultiHandler(create(nil), id[:])
	if e != nil || h == nil {
		return nil, core.ErrInvalidTransition
	}
	run := &execution{session: s, handler: h, outgoing: h.Listen()}
	if e = ctx.Err(); e != nil {
		run.release()
		return nil, e
	}
	return run, nil
}

// Only the owner calls release, after Start/Accept has returned. Handler.Stop
// at this pin fails to stop an active handler and can re-close a finished one.
// With no asynchronous producer, dropping the handler revokes all future work.
func (x *execution) release() {
	if x.handler == nil {
		return
	}
	if v, e := x.handler.Result(); e == nil {
		if config, ok := v.(*cmp.Config); ok {
			clearConfig(config)
		}
	}
	for _, msg := range x.retained {
		clear(msg.Data)
	}
	x.retained = nil
	x.handler = nil
	for {
		select {
		case msg, ok := <-x.outgoing:
			if !ok {
				x.outgoing = nil
				return
			}
			if msg != nil {
				clear(msg.Data)
			}
		default:
			x.outgoing = nil
			return
		}
	}
}
