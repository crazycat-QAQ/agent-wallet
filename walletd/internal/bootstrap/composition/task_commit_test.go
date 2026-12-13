//go:build linux || darwin

package composition

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	transport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	pair "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// Public test evidence only; no Taurus Config is generated or wallet capability enabled.
type taskTestMaterial struct {
	transcriptProtocol
	starts, activations atomic.Int32
	drop                *atomic.Bool
}

func (p *taskTestMaterial) Execute(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	p.starts.Add(1)
	return p.transcriptProtocol.Execute(ctx, d, io)
}
func (p *taskTestMaterial) Verified(_ context.Context, _ storage.TxPorts, r m.Record) (pair.CreationMaterial, error) {
	return pair.CreationMaterial{Config: r.OutcomeHash, Backup: sha256.Sum256(append([]byte(p.role), r.OutcomeHash[:]...))}, nil
}
func (p *taskTestMaterial) Activate(context.Context, storage.TxPorts, m.Record, pair.CreationMaterial) error {
	p.activations.Add(1)
	if p.drop != nil {
		p.drop.Store(true)
	}
	return nil
}

type dropTaskConn struct {
	net.Conn
	drop *atomic.Bool
}

func (c dropTaskConn) Write(b []byte) (int, error) {
	if c.drop.CompareAndSwap(true, false) {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

type taskCaptureWriter struct {
	http.ResponseWriter
	drop *atomic.Bool
}

func (w taskCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, r, e := w.ResponseWriter.(http.Hijacker).Hijack()
	if e != nil {
		return nil, nil, e
	}
	wire := dropTaskConn{c, w.drop}
	// The websocket library writes via the hijacked buffered writer.
	return wire, bufio.NewReadWriter(r.Reader, bufio.NewWriter(wire)), nil
}

type taskCommitFault struct {
	handler *transport.TaskTransport
	drop    *atomic.Bool
	opens   atomic.Int32
}

func (f *taskCommitFault) ServeMPC(ctx context.Context, w http.ResponseWriter, r *http.Request, s peer.CertificateStatement) {
	f.opens.Add(1)
	f.handler.ServeMPC(ctx, taskCaptureWriter{w, f.drop}, r, s)
}
func TestOwnerTaskRecoversLostCommitWithoutSecondKeygen(t *testing.T) {
	f, q := taskFixture(t)
	submitBoth(t, f, q)
	ctx := context.Background()
	ac, bc := &taskTestMaterial{transcriptProtocol: transcriptProtocol{core.RoleLocal}}, &taskTestMaterial{transcriptProtocol: transcriptProtocol{core.RolePolicy}, drop: new(atomic.Bool)}
	b, e := newWalletTaskTransport(f.b.s, f.b.provider.(taskHost), f.b.f.cfg, bc)
	if e != nil {
		t.Fatal(e)
	}
	hook := &taskCommitFault{handler: b, drop: bc.drop}
	id, _ := canonical.New()
	codec, _ := canonical.NewPeeringCodec()
	server, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, codec, id, hook)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { call, stop := context.WithTimeout(ctx, 5*time.Second); defer stop(); server.Close(call) }()
	cfg := f.a.f.cfg
	cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	a, e := newWalletTaskTransport(f.a.s, f.a.provider.(taskHost), cfg, ac)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Run(ctx, q.ID); e == nil {
		t.Fatal("lost final response looked complete")
	}
	head := func(h *pairingHTTP) string {
		var state string
		if e := h.s.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
			r, e := tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, peer.CreationRecord, string(q.ID))
			if e == nil {
				state = r.Body.State
			}
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return state
	}
	if head(f.b) != pair.CreateCommitted || head(f.a) != pair.CreateCommitting {
		t.Fatal("wrong asynchronous commit state")
	}
	if e = a.Run(ctx, q.ID); e != nil {
		t.Fatal("could not reconcile original task", e)
	}
	if head(f.a) != pair.CreateCommitted || head(f.b) != pair.CreateCommitted || ac.starts.Load() != 1 || bc.starts.Load() != 1 || ac.activations.Load() != 1 || bc.activations.Load() != 1 || hook.opens.Load() != 2 {
		t.Fatal("repeated math, promotion or connection")
	}
	rpc, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(port.Caller) error }).InstallPeerCaller(rpc); e != nil {
		t.Fatal(e)
	}
	query := peer.Command{Action: peer.TaskInspect, OperationID: "wallet-final-report", Environment: q.Pair.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: 1, Profile: "policy", Payload: []byte(q.ID)}
	status, view, out := peerOwnerCall(t, f.a, query, identity.ActionOwnerTaskRead)
	if status != 200 || !bytes.Contains(view.Payload, []byte("LOCAL_COMMITTED")) || !bytes.Contains(view.Payload, []byte("CONFIRMED")) {
		t.Fatal("signed commit summary", status, string(out))
	}
	query.Profile = ""
	query.Action = peer.TaskReceipt
	query.OperationID = "wallet-final-receipt"
	status, view, out = peerOwnerCall(t, f.a, query, identity.ActionOwnerTaskRead)
	if status != 200 || len(view.Receipt) == 0 || view.State != pair.CreateCommitted {
		t.Fatal("original commit receipt", status, string(out))
	}

}
