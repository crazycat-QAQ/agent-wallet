package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
	"time"
)

const signingProtocol = "agent-wallet.sign.v1"

const signFrameLimit = 512 << 10

type signFrame struct{ Body, Proof, Attachment []byte }
type signingChannel struct {
	client     *SigningClient
	ws         *websocket.Conn
	pair       string
	peerCert   []byte
	resultOnly bool
}

type signRuntime struct {
	gate *app.Gate
	node *pairing.TaskParticipant
	alg  mpc.Protocol
}

type SigningClient struct {
	*peertls.Client
	c    protocol.PeeringCodec
	id   protocol.CanonicalCodec
	peer port.Provider
	sign *signRuntime
}

func NewSigningClient(profiles map[string]string, p port.Provider, c protocol.PeeringCodec, id protocol.CanonicalCodec) (*SigningClient, error) {
	httpPeer, err := peertls.NewClient(profiles, p, c, id)
	if err != nil {
		return nil, err
	}
	return &SigningClient{Client: httpPeer, c: c, id: id, peer: p}, nil
}
func (c *SigningClient) EnableSign(g *app.Gate, n *pairing.TaskParticipant, alg mpc.Protocol) error {
	if c == nil || g == nil || n == nil || alg == nil {
		return core.ErrInvalidArgument
	}
	c.sign = &signRuntime{g, n, alg}
	return nil
}

type signPeer struct{ statement p.CertificateStatement }

func (s signPeer) Statement() p.CertificateStatement { return s.statement }
func (c *SigningClient) DialSigning(ctx context.Context, pair, remote, request string) (port.SigningChannel, error) {
	return c.dial(ctx, pair, remote, request, false)
}
func (c *SigningClient) RunRecoverySign(ctx context.Context, pair, remote string, d m.Descriptor) error {
	if c.sign == nil || d.Scope.Operation.AuthorizationKind != "owner_recovery" {
		return core.ErrAuthorizationDenied
	}
	ctx = op.WithSigningTrace(ctx, core.RoleLocal, d.Scope.Operation.RequestID)
	ch, e := c.dial(ctx, pair, remote, d.Scope.Operation.RequestID, false, "/recovery")
	if e != nil {
		return e
	}
	defer ch.Close()
	return ch.RunSign(ctx, d)
}
func (c *SigningClient) DialResult(ctx context.Context, pair, remote, request string) (port.ResultChannel, error) {
	return c.dial(ctx, pair, remote, request, true)
}
func (c *SigningClient) dial(ctx context.Context, pair, remote, request string, result bool, suffix ...string) (*signingChannel, error) {
	if !core.ValidToken(request, 128) {
		return nil, core.ErrInvalidArgument
	}
	profile := c.ProfileFor(remote)
	url, client, e := c.PeerHTTP(ctx, pair, profile)
	if e != nil {
		return nil, e
	}
	path := taskPath + request
	if len(suffix) == 1 {
		path += suffix[0]
	}
	if result {
		path += "/result"
	}
	ws, resp, e := websocket.Dial(ctx, "wss"+strings.TrimPrefix(url, "https")+path, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{signingProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return nil, core.ErrAuthenticationUnavailable
	}
	if ws.Subprotocol() != signingProtocol {
		ws.CloseNow()
		return nil, core.ErrAuthenticationFailed
	}
	var cert []byte
	if resp != nil && resp.TLS != nil && len(resp.TLS.PeerCertificates) == 1 {
		cert = append([]byte(nil), resp.TLS.PeerCertificates[0].Raw...)
	}
	ws.SetReadLimit(signFrameLimit)
	return &signingChannel{client: c, ws: ws, pair: pair, peerCert: cert, resultOnly: result}, nil
}
func (s *signingChannel) Close() { _ = s.ws.CloseNow() }
func (s *signingChannel) Call(c context.Context, pair, profile string, q p.PeerRequest) (p.Result, error) {
	if pair != s.pair || (s.resultOnly && !q.Body.Action.IsSignResult()) || (!s.resultOnly && q.Body.Action != p.PolicyHead && q.Body.Action != p.PolicyDeliver) {
		return p.Result{}, core.ErrScopeMismatch
	}
	return s.exchange(c, q, nil)
}
func (s *signingChannel) Reserve(c context.Context, q p.PeerRequest, proof []byte) (p.Result, error) {
	return s.exchange(c, q, proof)
}
func (s *signingChannel) exchange(c context.Context, q p.PeerRequest, attachment []byte) (p.Result, error) {
	body, e := s.client.c.EncodePeerCommand(q.Body)
	if e != nil {
		return p.Result{}, e
	}
	proof, e := s.client.id.EncodeSignedPeerEnvelope(q.Proof)
	if e != nil {
		return p.Result{}, e
	}
	frame, e := json.Marshal(signFrame{body, proof, attachment})
	if e != nil || len(frame) > signFrameLimit {
		return p.Result{}, core.ErrInvalidMessageEncoding
	}
	step, stop := context.WithTimeout(c, 20*time.Second)
	defer stop()
	if e = s.ws.Write(step, websocket.MessageBinary, frame); e != nil {
		op.SignFailure(step, op.FrameWrite, e)
		return p.Result{}, core.ErrAuthenticationUnavailable
	}
	typ, raw, e := s.ws.Read(step)
	if e != nil {
		op.SignFailure(step, op.FrameRead, e)
		return p.Result{}, core.ErrAuthenticationUnavailable
	}
	var reply signReply
	if typ != websocket.MessageBinary || json.Unmarshal(raw, &reply) != nil {
		return p.Result{}, core.ErrInvalidMessageEncoding
	}
	if reply.Error != "" {
		switch reply.Error {
		case "UNKNOWN":
			return p.Result{}, core.ErrCommitUnknown
		case core.ErrPolicyStateRecoveryBlocked.Error():
			return p.Result{}, core.ErrPolicyStateRecoveryBlocked
		case "QUOTA_INSUFFICIENT":
			return p.Result{}, quota.Insufficient
		case "WALLET_LOCKED":
			return p.Result{}, core.ErrWalletLocked
		default:
			return p.Result{}, core.ErrAuthorizationDenied
		}
	}
	return reply.Result, nil
}

type signReply struct {
	Result p.Result
	Error  string
}

func (t *TaskTransport) serveSigning(ctx context.Context, w http.ResponseWriter, r *http.Request, stmt p.CertificateStatement) {
	provider, codec, id := t.peer, t.peerCodec, t.codec
	request, ok := strings.CutPrefix(r.URL.Path, taskPath)
	request, recovery := strings.CutSuffix(request, "/recovery")
	request, resultOnly := strings.CutSuffix(request, "/result")
	receiver, available := provider.(port.SigningReceiver)
	if !ok || !available || !core.ValidToken(request, 128) || !upgradeHeaders(r, signingProtocol) {
		http.Error(w, "invalid opening", 403)
		return
	}
	ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{signingProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(signFrameLimit)
	if !resultOnly {
		ctx = op.WithSigningTrace(ctx, core.RolePolicy, request)
	}
	life, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	if recovery {
		d, e := t.node.SignDescriptor(life, request)
		if e != nil || d.Scope.Operation.AuthorizationKind != "owner_recovery" || d.Local.Device != stmt.Devices.Local || stmt.Issuer != d.Local.Device.Instance {
			return
		}
		_ = t.continueSign(life, ws, stmt, request, nil)
		return
	}
	var wallet core.WalletID
	for i := 0; i < 18; i++ {
		step, cancel := context.WithTimeout(life, 15*time.Second)
		typ, raw, e := ws.Read(step)
		op.SignFailure(step, op.FrameRead, e)
		cancel()
		if e != nil || typ != websocket.MessageBinary {
			return
		}
		var f signFrame
		if json.Unmarshal(raw, &f) != nil {
			return
		}
		exact, _ := json.Marshal(f)
		if !bytes.Equal(raw, exact) {
			return
		}
		b, e := codec.DecodePeerCommand(f.Body)
		if e != nil || b.PairingID != stmt.PairingID {
			return
		}
		if resultOnly {
			if !b.Action.IsSignResult() {
				return
			}
		} else if i == 0 {
			if b.Action != p.PolicyHead {
				return
			}
			wallet = b.WalletID
		} else if b.WalletID != wallet || b.Action != p.PolicyDeliver && b.Action != p.SignReserve {
			return
		}
		proof, e := id.DecodeSignedPeerEnvelope(f.Proof)
		if e != nil {
			return
		}
		q := p.PeerRequest{Body: b, Proof: proof}
		var rep signReply
		if resultOnly {
			rr, ok := provider.(port.ResultReceiver)
			if !ok || len(f.Attachment) != 0 {
				return
			}
			rep.Result, e = rr.HandleSignResult(life, signPeer{stmt}, request, q)
		} else if b.Action == p.SignReserve {
			rep.Result, e = receiver.HandleSigning(life, signPeer{stmt}, request, q, f.Attachment)
			op.SignFailure(life, op.SignReserve, e)
		} else {
			if len(f.Attachment) != 0 {
				return
			}
			rep.Result, e = provider.HandlePeer(life, signPeer{stmt}, q)
		}
		if e != nil {
			rep.Error = "DENIED"
			if errors.Is(e, core.ErrCommitUnknown) {
				rep.Error = "UNKNOWN"
			}
			if errors.Is(e, core.ErrPolicyStateRecoveryBlocked) {
				rep.Error = core.ErrPolicyStateRecoveryBlocked.Error()
			}
			if errors.Is(e, quota.Insufficient) {
				rep.Error = "QUOTA_INSUFFICIENT"
			}
			if errors.Is(e, core.ErrWalletLocked) {
				rep.Error = "WALLET_LOCKED"
			}
		}
		data, err := json.Marshal(rep)
		if err != nil {
			return
		}
		if writeErr := ws.Write(life, websocket.MessageBinary, data); writeErr != nil || e != nil {
			op.SignFailure(life, op.FrameWrite, writeErr)
			return
		}
		if b.Action == p.SignReserve {
			if t.sign == nil {
				return
			}
			_ = t.continueSign(ctx, ws, stmt, request, f.Attachment)
			return
		}
	}
}
