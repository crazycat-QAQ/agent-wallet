package transport

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
)

type outstandingIO struct{ io *protocolIO }

func TestRetiredResumePathIsRejectedBeforeSessionAdmission(t *testing.T) {
	req := httptest.NewRequest("GET", SessionPath+strings.Repeat("a", 64)+"/resume", nil)
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAA==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", Subprotocol)
	req.Header.Set("X-Wallet-MPC-Resume", "legacy-proof")
	res := httptest.NewRecorder()
	new(PeerMPCWebSocketHandler).ServeMPC(req.Context(), res, req, peer.CertificateStatement{})
	if res.Code != 403 {
		t.Fatal("recognized a retired resume route", res.Code)
	}
}

func (h outstandingIO) Execute(ctx context.Context, _ m.Descriptor, _ mpc.MessageIO) (mpc.Result, error) {
	call, done, e := h.io.borrow(ctx)
	if e != nil {
		return mpc.Result{}, e
	}
	go func() { <-call.Done(); done() }()
	return mpc.Result{State: m.Completed, Evidence: identity.MessageDigest{1}}, nil
}

func TestReturnedHandlerCannotLeaveRoundIOOutstanding(t *testing.T) {
	wire, stop := context.WithCancelCause(context.Background())
	defer stop(context.Canceled)
	ctx, cancel := context.WithCancel(wire)
	defer cancel()
	io := &protocolIO{conn: &Connection{frames: &framePump{ctx: wire, stop: stop}}, execution: ctx, stop: cancel}
	result, e := (scopedExecution{outstandingIO{io}, io}).Execute(ctx, m.Descriptor{}, io)
	if e != core.ErrInvalidTransition || result != (mpc.Result{}) {
		t.Fatal("finalized result with active IO", e)
	}
	if _, e = io.Receive(context.Background()); e != context.Canceled {
		t.Fatal("retained IO survived handler", e)
	}
}

func TestCancelledRoundCannotRetryOnOriginalSocket(t *testing.T) {
	wire, stop := context.WithCancelCause(context.Background())
	defer stop(context.Canceled)
	execute, end := context.WithCancel(wire)
	defer end()
	io := &protocolIO{conn: &Connection{frames: &framePump{ctx: wire, stop: stop}}, execution: execute, stop: end}
	call, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := io.Receive(call); e != context.Canceled || wire.Err() == nil {
		t.Fatal("failed receive did not terminate the attempt", e)
	}
	if e := io.Send(context.Background(), m.Round{Number: 3}, nil); e != context.Canceled {
		t.Fatal("retried on original socket", e)
	}
}
