package operations

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Signing evidence belongs to one participant's invocation, never a signing permission.
type SignPoint uint8

const (
	SignReserve SignPoint = iota
	ReceiptCommitted
	ReceiptReceived
	ReceiptMirrored
	Opening
	Opened
	RoundCompleted
	GateEntered
	GateCommitted
	Protocol
	FrameRead
	FrameWrite
	FramePing
	SignPoints
)

type SignObservation struct {
	Trace, Session string // domain-separated digests only
	Role           core.NodeRole
	Point          SignPoint
	LastRound      uint64
	ElapsedMS      int64
	RemainingMS    int64 // -1 when no deadline has been set
	FirstError     string
}

// Valid allows only correlation digests and closed error codes across the log boundary.
func (e SignObservation) Valid() bool {
	digest := func(value string) bool {
		if len(value) != 32 {
			return false
		}
		for i := range len(value) {
			b := value[i]
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
				return false
			}
		}
		return true
	}
	if !e.Role.Valid() || e.Point >= SignPoints || !digest(e.Trace) || e.Session != "" && !digest(e.Session) {
		return false
	}
	switch e.FirstError {
	case "", "deadline", "cancelled", "peer_closed", "network", "other":
		return true
	default:
		return core.ErrorCode(e.FirstError).Valid()
	}
}

type signSink interface{ RecordSign(SignObservation) }
type signingKey struct{}
type signingTrace struct {
	mu      sync.Mutex
	sink    signSink
	event   SignObservation
	expiry  time.Time
	started time.Time
	failed  bool
}

func RequestTraceID(request string) string { return traceHash("walletd/request-trace/v1", request) }

func traceHash(domain, value string) string {
	digest := sha256.Sum256([]byte(domain + "\x00" + value))
	return hex.EncodeToString(digest[:16])
}

func WithSigningTrace(ctx context.Context, role core.NodeRole, request string) context.Context {
	sink, ok := From(ctx).(signSink)
	if !ok || !role.Valid() || request == "" {
		return ctx
	}
	return context.WithValue(ctx, signingKey{}, &signingTrace{started: time.Now(), sink: sink, event: SignObservation{Role: role, Trace: RequestTraceID(request)}})
}

func traceOf(ctx context.Context) *signingTrace {
	if ctx == nil {
		return nil
	}
	tr, _ := ctx.Value(signingKey{}).(*signingTrace)
	return tr
}

func BindSignSession(ctx context.Context, session string, expiry time.Time) {
	if tr := traceOf(ctx); tr != nil && session != "" {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		tr.event.Session = traceHash("walletd/session-trace/v1", session)
		tr.expiry = expiry
	}
}

func SignMark(ctx context.Context, point SignPoint) { observe(ctx, point, 0, nil) }
func SignRound(ctx context.Context, round uint64)   { observe(ctx, RoundCompleted, round, nil) }
func SignFailure(ctx context.Context, point SignPoint, err error) {
	if err != nil {
		observe(ctx, point, 0, err)
	}
}
func observe(ctx context.Context, point SignPoint, round uint64, err error) {
	tr := traceOf(ctx)
	if tr == nil || point >= SignPoints {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if err != nil {
		if tr.failed {
			return
		}
		tr.failed = true
	} else if point == RoundCompleted {
		if round <= tr.event.LastRound {
			return
		}
		tr.event.LastRound = round
	}
	event := tr.event
	event.ElapsedMS = time.Since(tr.started).Milliseconds()
	event.Point = point
	if err != nil {
		event.FirstError = errorClass(err)
	}
	deadline, _ := ctx.Deadline()
	if !tr.expiry.IsZero() && (deadline.IsZero() || tr.expiry.Before(deadline)) {
		deadline = tr.expiry
	}
	event.RemainingMS = -1
	if !deadline.IsZero() {
		event.RemainingMS = max(int64(0), time.Until(deadline).Milliseconds())
	}
	tr.sink.RecordSign(event)
}

func errorClass(err error) string {
	var code core.ErrorCode
	var network net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.As(err, &network) && network.Timeout():
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed):
		return "peer_closed"
	case errors.As(err, &network):
		return "network"
	case errors.As(err, &code) && code.Valid():
		return code.Error()
	default:
		return "other"
	}
}
