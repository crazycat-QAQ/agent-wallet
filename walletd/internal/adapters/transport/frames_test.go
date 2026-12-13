package transport

import (
	"bytes"
	"context"
	"errors"
	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/metrics"
	"strings"
	"testing"
	"time"
)

type stalledSocket struct {
	incoming chan []byte
	writing  chan struct{}
	limit    int64
}

func (s *stalledSocket) SetReadLimit(v int64) { s.limit = v }
func (s *stalledSocket) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case b := <-s.incoming:
		return websocket.MessageBinary, b, nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}
func (s *stalledSocket) Write(ctx context.Context, _ websocket.MessageType, _ []byte) error {
	close(s.writing)
	<-ctx.Done()
	return ctx.Err()
}
func (s *stalledSocket) Ping(ctx context.Context) error { return ctx.Err() }
func TestBoundedFrameQueuesDrainOnPressure(t *testing.T) {
	for _, direction := range []string{"in", "out"} {
		t.Run(direction, func(t *testing.T) {
			s := &stalledSocket{incoming: make(chan []byte), writing: make(chan struct{})}
			p := startFrames(context.Background(), s, 0)
			defer p.stop(context.Canceled)
			if s.limit != m.MaxEnvelopeBytes {
				t.Fatal("wire limit")
			}
			var buffers [][]byte
			if direction == "in" {
				for range queueDepth + 1 {
					b := []byte("opaque test bytes")
					buffers = append(buffers, b)
					s.incoming <- b
				}
			} else {
				b := []byte("first")
				buffers = append(buffers, b)
				go p.send(context.Background(), b, nil)
				<-s.writing
				done := make(chan error, queueDepth+1)
				for range queueDepth + 1 {
					b := []byte("queued")
					buffers = append(buffers, b)
					go func() { done <- p.send(context.Background(), b, nil) }()
				}
				for range queueDepth + 1 {
					<-done
				}
			}
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
				t.Fatal("leaked workers")
			}
			if !errors.Is(context.Cause(p.ctx), errQueueFull) {
				t.Fatal(context.Cause(p.ctx))
			}
			for _, b := range buffers {
				if !bytes.Equal(b, make([]byte, len(b))) {
					t.Fatal("retained buffer")
				}
			}
		})
	}
}

func TestMPCWireRejectsTextAndOversize(t *testing.T) {
	for _, kind := range []string{"text", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			ready := make(chan struct{})
			release := make(chan struct{})
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, nil)
				if e != nil {
					return
				}
				defer c.CloseNow()
				<-ready
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				typ := websocket.MessageText
				data := []byte("foreign text")
				if kind == "oversize" {
					typ = websocket.MessageBinary
					data = make([]byte, m.MaxEnvelopeBytes+1)
				}
				_ = c.Write(ctx, typ, data)
				<-release
			}))
			defer s.Close()
			defer close(release)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			c, _, e := websocket.Dial(ctx, "wss"+strings.TrimPrefix(s.URL, "https"), &websocket.DialOptions{HTTPClient: s.Client()})
			if e != nil {
				t.Fatal(e)
			}
			defer c.CloseNow()
			p := startFrames(ctx, c, 0)
			close(ready)
			select {
			case <-p.done:
			case <-ctx.Done():
				t.Fatal("reader stalled")
			}
			if len(p.in) != 0 || context.Cause(p.ctx) == nil {
				t.Fatal("invalid data published")
			}
		})
	}
}

// Diagnostics fixture while an opaque payload is resident in a blocked IO
// worker. Exercise the Go stack dump, actual runtime metric samples, logger
// and error surface; this is not a promise about arbitrary OS memory dumps.
func TestMPCBlockedIODiagnosticsExcludePayload(t *testing.T) {
	scanner := canary.New(t)
	sample := []byte("MPC-secret-canary-in-blocked-writer")
	scanner.Add(t, "round-payload", sample)
	s := &stalledSocket{incoming: make(chan []byte), writing: make(chan struct{})}
	p := startFrames(context.Background(), s, 0)
	done := make(chan error, 1)
	owned := bytes.Clone(sample)
	go func() { done <- p.send(context.Background(), owned, nil) }()
	<-s.writing
	dump := make([]byte, 1<<20)
	n := runtime.Stack(dump, true)
	scanner.Check(t, "goroutine dump fixture", dump[:n])
	clear(dump)
	samples := []metrics.Sample{{Name: "/sched/goroutines:goroutines"}}
	metrics.Read(samples)
	var output bytes.Buffer
	slog.New(slog.NewJSONHandler(&output, nil)).Info("runtime metric", "metric", samples[0].Name, "value", samples[0].Value.Uint64())
	scanner.Check(t, "metrics fixture", output.Bytes())
	output.Reset()
	p.stop(errTransport)
	err := <-done
	<-p.done
	slog.New(slog.NewJSONHandler(&output, nil)).Error("session stopped", "error", err)
	scanner.Check(t, "log fixture", output.Bytes())
	if !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("blocked buffer not wiped")
	}
}

func TestMPCOversizeTerminatesWithEncodingFailure(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		defer c.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.Write(ctx, websocket.MessageBinary, make([]byte, m.MaxEnvelopeBytes+1))
	}))
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "wss"+strings.TrimPrefix(s.URL, "https"), &websocket.DialOptions{HTTPClient: s.Client()})
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	p := startFrames(ctx, c, 0)
	<-p.done
	if !errors.Is(context.Cause(p.ctx), core.ErrInvalidMessageEncoding) {
		t.Fatal("incorrect cause for malformed frame", context.Cause(p.ctx))
	}
}

func TestKeygenPeerWaitStartsWhenProtocolNeedsData(t *testing.T) {
	// The peer may send its frame while we are still inside Taurus Accept.
	const wait = 35 * time.Millisecond
	s := &stalledSocket{incoming: make(chan []byte), writing: make(chan struct{})}
	p := startFrames(context.Background(), s, wait)
	defer func() { p.stop(context.Canceled); <-p.done }()
	s.incoming <- []byte("next round")
	select {
	case <-p.ctx.Done():
		t.Fatal("local compute cancelled the session")
	case <-time.After(3 * wait):
	}
	frame, e := p.receive(context.Background())
	if e != nil || string(frame) != "next round" {
		t.Fatal("lost early peer frame", e)
	}
	clear(frame)
	started := time.Now()
	_, e = p.receive(context.Background())
	if !errors.Is(e, errTransport) || time.Since(started) < wait || !errors.Is(context.Cause(p.ctx), errTransport) {
		t.Fatal("missing peer response did not expire", e)
	}
}
func TestKeygenSessionDeadlineAlsoCancelsLocalCompute(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	s := &stalledSocket{incoming: make(chan []byte), writing: make(chan struct{})}
	p := startFrames(ctx, s, idleTimeout)
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("absolute session deadline did not stop reader")
	}
}
