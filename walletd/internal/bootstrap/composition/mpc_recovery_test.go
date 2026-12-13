package composition

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	mpcport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type dropAfterUpgrade struct{ http.ResponseWriter }

func (w dropAfterUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, r, e := w.ResponseWriter.(http.Hijacker).Hijack()
	if e != nil {
		return nil, nil, e
	}
	// coder/websocket has already sent 101. Discard the Ack and cut the TCP
	// connection; the client cannot turn that HTTP success into authentication.
	c.Close()
	return c, r, nil
}

type lostReceipt struct{ http.ResponseWriter }

func (w lostReceipt) Write(b []byte) (int, error) { w.WriteHeader(200); return len(b), nil }

type openingFaults struct {
	real      *transport.PeerMPCWebSocketHandler
	id        string
	stopFault atomic.Int32
}

func (s *openingFaults) ServeMPC(ctx context.Context, w http.ResponseWriter, r *http.Request, stmt peer.CertificateStatement) {
	if strings.HasSuffix(r.URL.Path, "/stop") {
		switch s.stopFault.Load() {
		case 1:
			http.Error(w, "unavailable", 503)
			return
		case 2:
			w = lostReceipt{w}
		}
	} else if r.URL.Path == transport.SessionPath+s.id {
		w = dropAfterUpgrade{w}
	}
	s.real.ServeMPC(ctx, w, r, stmt)
}
func TestMPCLostOpenAckDualFenceAndHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	old := d.Scope.SessionID
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	next.CreatedAt = identity.MessageTime(time.Now().UnixMilli())
	next.ExpiresAt = next.CreatedAt + 120000
	op.additional = next
	op.retry = true
	codec, _ := canonicalcbor.New()
	pc, _ := canonicalcbor.NewPeeringCodec()
	h, e := transport.NewPeerMPCWebSocketHandler(mpcGate(t, f.b, op), codec, func(ctx context.Context, _ m.Record, _ *transport.Connection) { <-ctx.Done() })
	if e != nil {
		t.Fatal(e)
	}
	faults := &openingFaults{real: h, id: old}
	server, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, pc, codec, faults)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(ctx)
	local := directMPC(t, f, op, "https://"+server.Address())
	if c, e := local.Open(ctx, d); e == nil || c != nil {
		t.Fatal("missing ACK admitted")
	}
	if recordFor(t, f.a, old).State != m.Unknown {
		t.Fatal("missing UNKNOWN")
	}
	faults.stopFault.Store(1)
	if e = local.ReplaceUnstarted(ctx, old, next); e == nil {
		t.Fatal("unilateral transfer")
	}
	if e = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := tx.MPCSessions().Create(tx.Context(), next, next.ExpiresAt)
		return e
	}); !errors.Is(e, core.ErrAlreadyExists) {
		t.Fatal("single receipt freed key", e)
	}
	faults.stopFault.Store(2)
	if e = local.ReplaceUnstarted(ctx, old, next); e == nil {
		t.Fatal("lost transfer receipt claimed success")
	}
	if recordFor(t, f.b, next.Scope.SessionID).State != m.Created {
		t.Fatal("expected committed remote successor")
	}
	faults.stopFault.Store(0)
	if e = local.ReplaceUnstarted(ctx, old, next); e != nil {
		t.Fatal("same-ID disposition recovery", e)
	}
	if e = local.ReplaceUnstarted(ctx, old, next); e != nil {
		t.Fatal("idempotent resolution", e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		r := recordFor(t, h, old)
		if r.State != m.Unknown {
			t.Fatal("old history rewritten")
		}
		if recordFor(t, h, next.Scope.SessionID).State != m.Created {
			t.Fatal("missing successor")
		}
		other := next
		other.Scope.SessionID = strings.Repeat("c", 64)
		if e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Fence(tx.Context(), old, other, other.CreatedAt)
			return e
		}); !errors.Is(e, core.ErrIdempotencyConflict) {
			t.Fatal("second successor", e)
		}
	}
	if c, e := local.Open(ctx, d); e == nil || c != nil {
		t.Fatal("late S1 reopened")
	}
	link, e := local.Open(ctx, next)
	if e != nil {
		t.Fatal("fresh authorized session", e)
	}
	if e = link.Close(); e != nil {
		t.Fatal(e)
	}
}

// Capture the real TLS connection at upgrade so the test can cut it after
// both original handlers have exchanged two rounds.
type captureSocket struct {
	http.ResponseWriter
	opened chan<- net.Conn
}

func (w captureSocket) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil {
		w.opened <- c
	}
	return c, rw, err
}

type singleSocketHandler struct {
	real   *transport.PeerMPCWebSocketHandler
	opened chan<- net.Conn
}

func (h singleSocketHandler) ServeMPC(ctx context.Context, w http.ResponseWriter, r *http.Request, stmt peer.CertificateStatement) {
	h.real.ServeMPC(ctx, captureSocket{w, h.opened}, r, stmt)
}

func TestMPCRoundTwoDisconnectPermanentlyStopsBothHandlers(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	next := d
	next.Scope.SessionID = strings.Repeat("b", 64)
	op.additional, op.retry = next, true
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	opened := make(chan net.Conn, 2)
	atTwo := make(chan error, 2)
	lateSend := make(chan error, 2)
	finished := make(chan error, 2)
	handler := func(role core.NodeRole) protocolFunc {
		return func(call context.Context, _ m.Descriptor, io mpcport.MessageIO) (mpcport.Result, error) {
			// A pre-change handler used to be able to acquire this capability.
			if _, ok := io.(interface {
				ReconnectAt(context.Context, identity.MessageDigest) error
			}); ok {
				atTwo <- core.ErrInvalidTransition
				return mpcport.Result{}, core.ErrInvalidTransition
			}
			for i, sender := range []core.NodeRole{core.RoleLocal, core.RolePolicy} {
				meta := m.Round{Number: uint64(i + 1), Type: "test", ID: string(sender)}
				var e error
				if role == sender {
					e = io.Send(call, meta, []byte(sender))
				} else {
					msg, err := io.Receive(call)
					e = err
					if e == nil && (msg.Header.Round != meta.Number || msg.Header.MessageID != meta.ID) {
						e = core.ErrScopeMismatch
					}
					msg.Destroy()
				}
				if e != nil {
					atTwo <- e
					return mpcport.Result{}, e
				}
			}
			atTwo <- nil
			<-call.Done()
			lateSend <- io.Send(context.Background(), m.Round{Number: 3, Type: "test", ID: "late"}, []byte("late"))
			// Even a handler returning apparent success after cancellation cannot commit it.
			return mpcport.Result{State: m.Completed, Evidence: identity.MessageDigest{1}}, nil
		}
	}
	codec, _ := canonicalcbor.New()
	pc, _ := canonicalcbor.NewPeeringCodec()
	real, e := transport.NewPeerMPCWebSocketHandler(mpcGate(t, f.b, op), codec, func(call context.Context, _ m.Record, c *transport.Connection) {
		_, err := c.Run(call, handler(core.RolePolicy))
		finished <- err
	})
	if e != nil {
		t.Fatal(e)
	}
	s, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, pc, codec, singleSocketHandler{real, opened})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close(ctx)
	local := directMPC(t, f, op, "https://"+s.Address())
	c, e := local.Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	go func() { _, err := c.Run(ctx, handler(core.RoleLocal)); finished <- err }()
	for range 2 {
		select {
		case err := <-atTwo:
			if err != nil {
				t.Fatal("round two", err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	socket := <-opened
	if e = socket.Close(); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		select {
		case err := <-finished:
			if err == nil {
				t.Fatal("disconnected execution succeeded")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := <-lateSend; err == nil {
			t.Fatal("third round admitted")
		}
	}
	for _, node := range []*pairingHTTP{f.a, f.b} {
		row := recordFor(t, node, d.Scope.SessionID)
		if row.State != m.Unknown || row.OutcomeHash != (identity.MessageDigest{}) {
			t.Fatal("unverified result released the key", row.State)
		}
		if err := node.s.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
			_, err := tx.MPCSessions().Create(tx.Context(), next, next.ExpiresAt)
			return err
		}); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatal("key slot was released", err)
		}
	}
	if reopened, err := local.Open(ctx, d); reopened != nil || err == nil {
		t.Fatal("old session reopened")
	}
	if e = local.ReplaceUnstarted(ctx, d.Scope.SessionID, next); !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("used grant admitted as a fresh opening", e)
	}
	select {
	case <-opened:
		t.Fatal("replacement socket opened")
	default:
	}
}
