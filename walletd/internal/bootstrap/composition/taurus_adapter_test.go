//go:build linux || darwin

package composition

import (
	"context"
	peerModel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Observe only public metadata, including the two messages with different
// delivery semantics in round 4. The standard transport authenticates them.
type cmpTraffic struct {
	mpc.MessageIO
	roundFourDirect, roundFourBroadcast bool
	sends                               int
}

func (c *cmpTraffic) Send(ctx context.Context, r m.Round, data []byte) error {
	if r.Number == 4 {
		if r.Broadcast {
			c.roundFourBroadcast = true
		} else {
			c.roundFourDirect = true
		}
	}
	c.sends++
	return c.MessageIO.Send(ctx, r, data)
}

type cmpObservation struct {
	result            mpc.Result
	err               error
	sends             int
	direct, broadcast bool
}
type cmpCandidate struct {
	info    mpc.ConfigInfo
	cleared <-chan struct{}
}

func testedCMP(t *testing.T, h *pairingHTTP) (mpc.Protocol, <-chan cmpCandidate, <-chan cmpObservation) {
	t.Helper()
	candidates := make(chan cmpCandidate, 1)
	done := make(chan cmpObservation, 1)
	consumer, e := tauruscmp.NewKeygen(h.f.cfg.NodeRole, func(ctx context.Context, d m.Descriptor, info mpc.ConfigInfo, blob secret.SecretBytes) error {
		scope, e := mpc.ConfigScopeFor(d, h.f.cfg.NodeRole)
		if e != nil {
			return e
		}
		restored, e := tauruscmp.InspectActiveConfig(ctx, scope, blob, info.ConfigID)
		if e != nil || restored != info {
			return core.ErrWalletCreationUncertain
		}
		candidates <- cmpCandidate{info, blob.Cleared()}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return protocolFunc(func(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
		traffic := &cmpTraffic{MessageIO: io}
		// Confirm the real task granted its one mathematical start before crossing
		// the adapter boundary; no test authorization substitutes for the Owner grant.
		err := h.s.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
			observation, e := tx.MPCSessions().LatestKeygen(tx.Context(), storage.KeygenReportScope{WalletID: d.Scope.WalletID, BindingHash: d.Scope.WalletBindingHash}, d.Scope.Operation.WalletCreationID)
			if e != nil || observation.SessionID != d.Scope.SessionID || !observation.StartAllocated || observation.State != m.Running {
				return core.ErrAuthorizationDenied
			}
			return nil
		})
		var result mpc.Result
		if err == nil {
			result, err = consumer.Execute(ctx, d, traffic)
		}
		done <- cmpObservation{result, err, traffic.sends, traffic.roundFourDirect, traffic.roundFourBroadcast}
		return result, err
	}), candidates, done
}

func TestTaurusCMPKeygenOverOwnerTaskWebSocket(t *testing.T) {
	// Real CMP uses the protected Owner task entry, including its computation
	// and peer-response timing rules. Keep this observer independent of commit.
	f, q := protectedTask(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	a, ca, da := testedCMP(t, f.a)
	b, cb, db := testedCMP(t, f.b)
	peer, e := newWalletTaskTransport(f.b.s, f.b.provider.(taskHost), f.b.f.cfg, b)
	if e != nil {
		t.Fatal(e)
	}
	pc, _ := canonicalcbor.NewPeeringCodec()
	id, _ := canonicalcbor.New()
	server, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, pc, id, peer)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		stop, close := context.WithTimeout(context.Background(), 5*time.Second)
		defer close()
		_ = server.Close(stop)
	}()
	cfg := f.a.f.cfg
	cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	local, e := newWalletTaskTransport(f.a.s, f.a.provider.(taskHost), cfg, a)
	if e != nil {
		t.Fatal(e)
	}
	if e = local.Run(ctx, q.ID); e != nil {
		for _, ch := range []<-chan cmpObservation{da, db} {
			select {
			case o := <-ch:
				t.Logf("adapter outcome err=%v sends=%d round4direct=%t round4broadcast=%t", o.err, o.sends, o.direct, o.broadcast)
			case <-time.After(3 * time.Second):
				t.Log("no adapter result yet")
			}
		}
		t.Fatal("real CMP task", e)
	}
	for _, ch := range []<-chan cmpObservation{da, db} {
		select {
		case o := <-ch:
			if o.err != nil || o.result.State != m.Completed || o.sends != 5 || !o.direct || !o.broadcast {
				t.Fatal("incomplete real rounds", o.err, o.sends)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	left, right := <-ca, <-cb
	if left.info.ConfigID != right.info.ConfigID || left.info.RootPublicKey != right.info.RootPublicKey || left.info.ChainKeyHash != right.info.ChainKeyHash || left.info.OwnPublicShare == right.info.OwnPublicShare || left.info.Scope.Role != core.RoleLocal || right.info.Scope.Role != core.RolePolicy {
		t.Fatal("incorrect two-party candidate")
	}
	for _, cand := range []cmpCandidate{left, right} {
		select {
		case <-cand.cleared:
		case <-ctx.Done():
			t.Fatal("secret borrow not revoked")
		}
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		e = h.s.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
			w, e := tx.Wallets().Get(tx.Context(), core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
			if e != nil || w.State != core.WalletCreatePending {
				return core.ErrInvalidTransition
			}
			return nil
		})
		if e != nil {
			t.Fatal("candidate test activated W1", e)
		}
	}
}

// Interpose only after a real, signed CMP round-2 broadcast was written.
// The original TCP connection is cut while both algorithms are alive.
type cmpFaultPeer struct {
	real   peertls.MPCHandler
	socket chan<- net.Conn
}

func (h cmpFaultPeer) ServeMPC(ctx context.Context, w http.ResponseWriter, r *http.Request, s peerModel.CertificateStatement) {
	h.real.ServeMPC(ctx, captureSocket{w, h.socket}, r, s)
}

type pauseAfterCMPSend struct {
	mpc.MessageIO
	sent chan<- struct{}
}

func (p pauseAfterCMPSend) Send(ctx context.Context, r m.Round, raw []byte) error {
	if e := p.MessageIO.Send(ctx, r, raw); e != nil {
		return e
	}
	p.sent <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}
func TestTaurusDisconnectStopsBothOriginalKeygens(t *testing.T) {
	f, q := taskFixture(t)
	submitBoth(t, f, q)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sent := make(chan struct{}, 4)
	done := make(chan error, 2)
	candidate := make(chan struct{}, 2)
	protocol := func(role core.NodeRole) mpc.Protocol {
		alg, e := tauruscmp.NewKeygen(role, func(context.Context, m.Descriptor, mpc.ConfigInfo, secret.SecretBytes) error {
			candidate <- struct{}{}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
		return protocolFunc(func(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
			res, e := alg.Execute(ctx, d, pauseAfterCMPSend{io, sent})
			done <- e
			return res, e
		})
	}
	b, e := newWalletTaskTransport(f.b.s, f.b.provider.(taskHost), f.b.f.cfg, protocol(core.RolePolicy))
	if e != nil {
		t.Fatal(e)
	}
	pc, _ := canonicalcbor.NewPeeringCodec()
	id, _ := canonicalcbor.New()
	opened := make(chan net.Conn, 2)
	server, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", f.b.provider, pc, id, cmpFaultPeer{b, opened})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		stop, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		server.Close(stop)
	}()
	cfg := f.a.f.cfg
	cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	a, e := newWalletTaskTransport(f.a.s, f.a.provider.(taskHost), cfg, protocol(core.RoleLocal))
	if e != nil {
		t.Fatal(e)
	}
	finished := make(chan error, 1)
	go func() { finished <- a.Run(ctx, q.ID) }()
	for range 2 {
		select {
		case <-sent:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	select {
	case c := <-opened:
		if e = c.Close(); e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for range 2 {
		select {
		case e := <-done:
			if e == nil {
				t.Fatal("dead socket produced success")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if e = <-finished; e == nil || len(candidate) != 0 {
		t.Fatal("interrupted execution produced a candidate")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		r, e := h.provider.(taskHost).TaskParticipant().Task(storage.PeerAdmission(ctx), q.ID)
		if e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(5 * time.Second)
		for recordFor(t, h, r.SessionID).State == m.Running && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if recordFor(t, h, r.SessionID).State != m.Unknown {
			t.Fatal("lost result did not remain unknown")
		}
	}
	if e = a.Run(ctx, q.ID); e == nil || len(opened) != 0 {
		t.Fatal("consumed grant reopened a mathematical attempt")
	}
}
