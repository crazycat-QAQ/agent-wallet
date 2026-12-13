package transport

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

const Subprotocol = "agent-wallet.mpc.v1"
const SessionPath = "/peer/v1/mpc/sessions/"
const openHeader = "X-Wallet-MPC-Open"
const maxProof = 8192

// Includes both peers' database-backed identity, binding and operation checks
// in addition to the TLS handshake and signed ACK. Individual writes stay short.
const handshakeTimeout = 15 * time.Second

// Connection owns one authenticated socket and its bounded IO workers.
type Connection struct {
	started   atomic.Bool
	ended     atomic.Bool
	ctx       context.Context
	cancel    context.CancelFunc
	socket    *websocket.Conn
	frames    *framePump
	pair      string
	sendSlots chan struct{}
	receiveMu sync.Mutex
	gate      *app.Gate
	record    m.Record
	once      sync.Once
	err       error
}

func connection(parent context.Context, ws *websocket.Conn, g *app.Gate, r m.Record, deadline time.Time, pid string, protectedKeygen bool) *Connection {
	ctx, cancel := context.WithDeadline(parent, deadline)
	frames := startFrames(ctx, ws, peerResponseWindow(r.Descriptor.Scope.Operation.Kind, protectedKeygen))
	c := &Connection{ctx: frames.ctx, cancel: cancel, socket: ws, frames: frames, gate: g, record: r, pair: pid, sendSlots: make(chan struct{}, queueDepth)}
	context.AfterFunc(c.ctx, func() { _ = c.Close() })
	return c
}

// Time spent in local CMP mathematics or verified storage is bounded by the
// session/lease deadline. The peer-response timer starts when Receive needs data.
func peerResponseWindow(kind m.OperationKind, protectedKeygen bool) time.Duration {
	if protectedKeygen || kind == m.Sign || kind == m.Refresh {
		return idleTimeout
	}
	return 0
}
func (c *Connection) Descriptor() m.Descriptor { return c.record.Descriptor }
func (c *Connection) Context() context.Context { return c.ctx }
func (c *Connection) Close() error {
	c.once.Do(func() {
		// Run seals and drains its borrowed IO before publishing a result.
		// Only a verified completion may gracefully drain the peer's final frame.
		if c.ended.Load() && c.ctx.Err() == nil {
			_ = c.socket.Close(websocket.StatusNormalClosure, "")
		} else {
			c.cancel()
			_ = c.socket.CloseNow()
		}
		c.cancel()
		<-c.frames.done
		if !c.ended.Load() {
			c.err = lost(c.gate, c.record)
		}
	})
	return c.err
}
func lost(g *app.Gate, r m.Record) error {
	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	// The SQLite UOW returns BUSY before entry when another local session
	// holds the transaction. Retry only this same-ID, monotone cleanup.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := g.Disconnected(ctx, r)
		if !errors.Is(err, core.ErrTransactionInUse) && !errors.Is(err, core.ErrVersionConflict) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type Connected func(context.Context, m.Record, *Connection)
type PeerMPCWebSocketHandler struct {
	gate      *app.Gate
	codec     protocol.CanonicalCodec
	connected Connected
}

func NewPeerMPCWebSocketHandler(g *app.Gate, c protocol.CanonicalCodec, connected Connected) (*PeerMPCWebSocketHandler, error) {
	if g == nil || c == nil || connected == nil {
		return nil, core.ErrInvalidArgument
	}
	return &PeerMPCWebSocketHandler{gate: g, codec: c, connected: connected}, nil
}
func single(r *http.Request, name string) string {
	values := r.Header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}
func headerOK(r *http.Request) bool { return upgradeHeaders(r, Subprotocol) }
func upgradeHeaders(r *http.Request, protocol string) bool {
	if r.Method != "GET" || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.RawPath != "" || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		return false
	}
	if !strings.EqualFold(single(r, "Upgrade"), "websocket") || single(r, "Sec-WebSocket-Version") != "13" || single(r, "Sec-WebSocket-Protocol") != protocol {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(single(r, "Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// Called only by the peer listener after TLS pinning and a fresh DER check.
// All pre-upgrade failures have the same public response.
func (h *PeerMPCWebSocketHandler) ServeMPC(life context.Context, w http.ResponseWriter, r *http.Request, statement peer.CertificateStatement) {
	if strings.HasSuffix(r.URL.Path, "/stop") {
		h.stopOpening(w, r, statement)
		return
	}
	deny := func() { http.Error(w, "peer session unavailable", http.StatusForbidden) }
	id, ok := strings.CutPrefix(r.URL.Path, SessionPath)
	if !ok || !m.ValidSessionID(id) || !headerOK(r) || r.TLS == nil {
		deny()
		return
	}
	value := single(r, openHeader)
	if len(value) == 0 || len(value) > base64.StdEncoding.EncodedLen(maxProof) {
		deny()
		return
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(value)
	if e != nil || len(raw) > maxProof {
		deny()
		return
	}
	proof, e := h.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		deny()
		return
	}
	peerExpiry := time.UnixMilli(int64(statement.NotAfter))
	ctx, cancel := context.WithDeadline(r.Context(), minDeadline(peerExpiry, time.Now().Add(handshakeTimeout)))
	defer cancel()
	pid := statement.PairingID
	rec, e := h.gate.PolicyBegin(ctx, pid, id, statement, proof)
	if e != nil {
		deny()
		return
	}
	// Before ownership transfers to Connection, any uncertain exit keeps the
	// original slot fenced. Even a failed upgrade never manufactures a new ID.
	transferred := false
	defer func() {
		if !transferred {
			_ = lost(h.gate, rec)
		}
	}()
	ack, e := h.gate.Proof(ctx, pid, rec)
	if e != nil {
		deny()
		return
	}
	frame, e := h.codec.EncodeSignedPeerEnvelope(ack)
	if e != nil || len(frame) > maxProof {
		deny()
		return
	}
	// Recheck the live binding and operation at the final admission CAS before 101.
	recAuth, e := h.gate.PolicyAuthenticated(ctx, pid, rec)
	if e != nil {
		deny()
		return
	}
	deadline, e := h.gate.Deadline(ctx, recAuth)
	if e != nil || ctx.Err() != nil {
		deny()
		return
	}
	deadline = minDeadline(deadline, peerExpiry)
	ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	// Finish the ACK before the round reader or writer is admitted.
	send, stop := context.WithDeadline(life, minDeadline(deadline, time.Now().Add(writeTimeout)))
	defer stop()
	if ws.Subprotocol() != Subprotocol || ws.Write(send, websocket.MessageBinary, frame) != nil {
		_ = ws.CloseNow()
		return
	}
	c := connection(life, ws, h.gate, recAuth, deadline, pid, false)
	transferred = true
	defer c.Close()
	h.connected(c.ctx, recAuth, c)
}
func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
