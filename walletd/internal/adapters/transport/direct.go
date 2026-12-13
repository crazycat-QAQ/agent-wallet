package transport

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	mpcport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type DirectWebSocketTransport struct {
	gate          *app.Gate
	endpoints     *peertls.PinnedEndpoints
	peer          peerport.Provider
	codec         protocol.CanonicalCodec
	pair, profile string
}

var _ mpcport.Transport = (*DirectWebSocketTransport)(nil)

// Pair and endpoint profile are fixed by trusted composition, never a request URL.
func NewDirectWebSocketTransport(g *app.Gate, p peerport.Provider, profiles map[string]string, pid, profile string) (*DirectWebSocketTransport, error) {
	if g == nil || !m.ValidSessionID(pid) || !core.ValidToken(profile, 128) || profiles[profile] == "" {
		return nil, core.ErrInvalidArgument
	}
	ep, e := peertls.NewPinnedEndpoints(profiles, p)
	if e != nil {
		return nil, e
	}
	codec, e := canonicalcbor.New()
	if e != nil {
		return nil, e
	}
	return &DirectWebSocketTransport{g, ep, p, codec, pid, profile}, nil
}
func (t *DirectWebSocketTransport) Open(ctx context.Context, d m.Descriptor) (mpcport.SessionConnection, error) {
	if t == nil || ctx == nil || d.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	ctx = storage.PeerAdmission(ctx)
	handshake, stop := context.WithTimeout(ctx, handshakeTimeout)
	defer stop()
	if d.Scope.Operation.Kind == m.Sign {
		reader, ok := t.peer.(interface {
			EnsureSigningPolicy(context.Context, string, core.WalletID, string) error
		})
		if !ok {
			return nil, core.ErrAuthorizationUnavailable
		}
		if e := reader.EnsureSigningPolicy(handshake, t.pair, d.Scope.WalletID, t.profile); e != nil {
			return nil, e
		}
	}
	opening, e := t.gate.LocalBegin(handshake, t.pair, d)
	if e != nil {
		return nil, e
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = lost(t.gate, opening)
		}
	}()
	deadline, e := t.gate.Deadline(handshake, opening)
	if e != nil {
		return nil, e
	}
	dial, cancel := context.WithDeadline(handshake, deadline)
	defer cancel()
	proof, e := t.gate.Proof(dial, t.pair, opening)
	if e != nil {
		return nil, e
	}
	raw, e := t.codec.EncodeSignedPeerEnvelope(proof)
	if e != nil || len(raw) > maxProof {
		return nil, core.ErrInvalidMessageEncoding
	}
	endpoint, client, e := t.endpoints.HTTP(dial, t.pair, t.profile)
	if e != nil {
		return nil, e
	}
	defer client.CloseIdleConnections()
	url := "wss" + strings.TrimPrefix(endpoint, "https") + SessionPath + d.Scope.SessionID
	ws, resp, e := websocket.Dial(dial, url, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled, HTTPHeader: http.Header{openHeader: []string{base64.StdEncoding.EncodeToString(raw)}}})
	if e != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return nil, core.ErrAuthenticationFailed
	}
	defer func() {
		if !transferred {
			_ = ws.CloseNow()
		}
	}()
	if resp == nil || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || len(resp.TLS.PeerCertificates) != 1 || ws.Subprotocol() != Subprotocol || len(resp.Header.Values("Sec-WebSocket-Protocol")) != 1 || len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return nil, core.ErrAuthenticationFailed
	}
	ws.SetReadLimit(maxProof)
	typ, data, e := ws.Read(dial)
	if e != nil || typ != websocket.MessageBinary || len(data) > maxProof {
		return nil, core.ErrAuthenticationFailed
	}
	ack, e := t.codec.DecodeSignedPeerEnvelope(data)
	if e != nil {
		return nil, core.ErrAuthenticationFailed
	}
	statement, e := t.peer.VerifyPeerTLS(dial, resp.TLS.PeerCertificates[0].Raw)
	if e != nil {
		return nil, core.ErrAuthenticationFailed
	}
	deadline = minDeadline(deadline, time.UnixMilli(int64(statement.NotAfter)))
	admit, end := context.WithDeadline(dial, deadline)
	defer end()
	authenticated, e := t.gate.LocalAuthenticated(admit, t.pair, opening, statement, ack)
	if e != nil {
		return nil, e
	}
	if e = admit.Err(); e != nil {
		return nil, e
	}
	link := connection(ctx, ws, t.gate, authenticated, deadline, t.pair, false)
	transferred = true
	return link, nil
}
