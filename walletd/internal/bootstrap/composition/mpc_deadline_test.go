package composition

import (
	"context"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
)

// Impose a shorter acceptance window on an otherwise genuinely verified pin.
type shorterPeerWindow struct {
	peerport.Provider
	end identity.MessageTime
}

func (v shorterPeerWindow) VerifyPeerTLS(ctx context.Context, der []byte) (peer.CertificateStatement, error) {
	s, e := v.Provider.VerifyPeerTLS(ctx, der)
	if e == nil {
		s.NotAfter = min(s.NotAfter, v.end)
	}
	return s, e
}

func TestMPCBothConnectionsHonorPinnedIdentityDeadline(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	aEnd := identity.MessageTime(time.Now().Add(20 * time.Second).UnixMilli())
	bEnd := aEnd + 5000
	bDeadline := make(chan time.Time, 1)
	wire, _ := canonicalcbor.New()
	peerCodec, _ := canonicalcbor.NewPeeringCodec()
	handler, e := transport.NewPeerMPCWebSocketHandler(mpcGate(t, f.b, op), wire, func(call context.Context, _ m.Record, _ *transport.Connection) {
		end, _ := call.Deadline()
		bDeadline <- end
		<-call.Done()
	})
	if e != nil {
		t.Fatal(e)
	}
	server, e := peertls.StartWithMPC(ctx, "127.0.0.1:0", shorterPeerWindow{f.b.provider, bEnd}, peerCodec, wire, handler)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(ctx)
	tr, e := transport.NewDirectWebSocketTransport(mpcGate(t, f.a, op), shorterPeerWindow{f.a.provider, aEnd}, map[string]string{"policy": "https://" + server.Address()}, f.pair, "policy")
	if e != nil {
		t.Fatal(e)
	}
	c, e := tr.Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	end, _ := c.Context().Deadline()
	if end.UnixMilli() != int64(aEnd) {
		t.Fatal("Local admitted past the Policy pin")
	}
	select {
	case end := <-bDeadline:
		if end.UnixMilli() != int64(bEnd) {
			t.Fatal("Policy admitted past the Local pin")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
