package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const taskPath = "/peer/v1/tasks/"
const taskProtocol = "agent-wallet.task.v1"
const taskFrameLimit = 64 << 10

type TaskTransport struct {
	peerCodec protocol.PeeringCodec
	node      *pairing.TaskParticipant
	gate      *app.Gate
	peer      port.Provider
	profiles  map[string]string
	entropy   crypto.EntropySource
	codec     protocol.CanonicalCodec
	creation  pairing.CreationEvidence
	algorithm mpc.Protocol
	sign      mpc.Protocol
}

func (t *TaskTransport) UseSignProtocol(p mpc.Protocol) { t.sign = p }
func (t *TaskTransport) Gate() *app.Gate                { return t.gate }

func NewTaskTransport(node *pairing.TaskParticipant, g *app.Gate, provider port.Provider, profiles map[string]string, entropy crypto.EntropySource, algorithm mpc.Protocol) (*TaskTransport, error) {
	if node == nil || g == nil || provider == nil || entropy == nil {
		return nil, core.ErrInvalidArgument
	}
	c, e := canonicalcbor.New()
	if e != nil {
		return nil, e
	}
	creation, _ := algorithm.(pairing.CreationEvidence)
	peerCodec, e := canonicalcbor.NewPeeringCodec()
	if e != nil {
		return nil, e
	}
	return &TaskTransport{peerCodec: peerCodec, node: node, gate: g, peer: provider, profiles: profiles, entropy: entropy, codec: c, creation: creation, algorithm: algorithm}, nil
}
func taskRead(ctx context.Context, ws *websocket.Conn) ([]byte, error) {
	step, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	typ, raw, e := ws.Read(step)
	if e != nil {
		return nil, e
	}
	if typ != websocket.MessageBinary || len(raw) == 0 || len(raw) > taskFrameLimit {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func taskWrite(ctx context.Context, ws *websocket.Conn, raw []byte) error {
	if len(raw) == 0 || len(raw) > taskFrameLimit {
		return core.ErrInvalidArgument
	}
	step, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return ws.Write(step, websocket.MessageBinary, raw)
}
func checkTaskPeer(r p.TaskRecord, s peer.CertificateStatement, remote p.Device) error {
	t := r.Task
	if s.Validate() != nil || s.PairingID != t.Pair.PairingID || s.Devices != t.Pair.Devices || s.Environment != t.Pair.Environment || s.Issuer != remote.Instance {
		return core.ErrScopeMismatch
	}
	return nil
}
func (t *TaskTransport) ServeMPC(life context.Context, w http.ResponseWriter, req *http.Request, stmt peer.CertificateStatement) {
	if t.refreshPeer(life, w, req, stmt) {
		return
	}
	if single(req, "Sec-WebSocket-Protocol") == signingProtocol {
		t.serveSigning(life, w, req, stmt)
		return
	}
	if strings.HasPrefix(req.URL.Path, SessionPath) && strings.HasSuffix(req.URL.Path, "/stop") {
		(&PeerMPCWebSocketHandler{gate: t.gate, codec: t.codec}).stopOpening(w, req, stmt)
		return
	}
	id, ok := strings.CutPrefix(req.URL.Path, taskPath)
	id, recovery := strings.CutSuffix(id, "/commit")
	id, disposition := strings.CutSuffix(id, "/disposition")
	deny := func() { http.Error(w, "peer task unavailable", http.StatusForbidden) }
	if !ok || !core.OperationID(id).Valid() || !upgradeHeaders(req, taskProtocol) || req.TLS == nil {
		deny()
		return
	}
	check, stop := context.WithTimeout(req.Context(), handshakeTimeout)
	defer stop()
	var row p.TaskRecord
	var e error
	if disposition {
		row, _, e = t.node.StoppedTask(check, core.OperationID(id))
	} else if recovery {
		if t.creation == nil {
			deny()
			return
		}
		row, e = t.node.CompletedTask(check, core.OperationID(id))
	} else {
		row, e = t.node.Task(check, core.OperationID(id))
	}
	if e != nil || checkTaskPeer(row, stmt, row.Task.Pair.Devices.Local) != nil {
		deny()
		return
	}
	ws, e := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{taskProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(taskFrameLimit)
	deadline := minDeadline(time.UnixMilli(int64(stmt.NotAfter)), time.UnixMilli(int64(row.ValidUntil)))
	if recovery || disposition {
		deadline = minDeadline(time.UnixMilli(int64(stmt.NotAfter)), time.Now().Add(2*handshakeTimeout))
	}
	ctx, cancel := context.WithDeadline(life, deadline)
	defer cancel()
	if disposition {
		_ = t.retirePolicy(ctx, ws, row)
		return
	}
	if recovery {
		_ = t.finishPolicy(ctx, row.Task.ID, socketControl(ws))
		return
	}
	for _, phase := range []p.TaskPhase{p.TaskPeerConfirmed, p.TaskWalletConfirmed} {
		raw, e := taskRead(ctx, ws)
		if e != nil {
			return
		}
		receipt, e := t.node.BindingStep(ctx, row.Task.ID, phase, raw)
		if e != nil {
			return
		}
		if taskWrite(ctx, ws, receipt) != nil {
			return
		}
	}
	if !t.keygenReady(row) || row.Task.Kind == p.WalletBind {
		_ = taskWrite(ctx, ws, []byte("BINDINGS_CONFIRMED"))
		return
	}
	if taskWrite(ctx, ws, []byte("KEYGEN_AVAILABLE")) != nil {
		return
	}
	if e = t.policyAlgorithm(ctx, ws, row, stmt, deadline); e != nil {
		return
	}
}
func (t *TaskTransport) policyAlgorithm(ctx context.Context, ws *websocket.Conn, row p.TaskRecord, stmt peer.CertificateStatement, deadline time.Time) error {
	sid, e := taskRead(ctx, ws)
	if e != nil {
		return e
	}
	d, e := t.node.Stage(ctx, row.Task.ID, string(sid))
	if e != nil {
		return e
	}
	if d.State != m.Created {
		return core.ErrInvalidTransition
	}
	if e = taskWrite(ctx, ws, []byte("SESSION_STAGED")); e != nil {
		return e
	}
	raw, e := taskRead(ctx, ws)
	if e != nil {
		return e
	}
	proof, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return e
	}
	pid := row.Task.Pair.PairingID
	open, e := t.gate.PolicyBegin(ctx, pid, string(sid), stmt, proof)
	if e != nil {
		return e
	}
	handed := false
	defer func() {
		if !handed {
			_ = lost(t.gate, open)
		}
	}()
	ack, e := t.gate.Proof(ctx, pid, open)
	if e != nil {
		return e
	}
	rec, e := t.gate.PolicyAuthenticated(ctx, pid, open)
	if e != nil {
		return e
	}
	raw, e = t.codec.EncodeSignedPeerEnvelope(ack)
	if e != nil {
		return e
	}
	if e = taskWrite(ctx, ws, raw); e != nil {
		return e
	}
	c := connection(ctx, ws, t.gate, rec, minDeadline(deadline, time.UnixMilli(int64(d.Descriptor.ExpiresAt))), pid, row.Task.Protected())
	handed = true
	defer c.Close()
	result, e := c.Run(ctx, t.algorithm)
	if e == nil && result.State == m.Completed && t.creation != nil {
		return t.finishPolicy(ctx, row.Task.ID, connectedControl(c))
	}
	return e
}

// Only locally configured profiles may be dialed. Multiple named peers must
// identify the policy instance explicitly; a single endpoint is unambiguous.
func (t *TaskTransport) profile(id core.InstanceID) (string, error) {
	if t.profiles[string(id)] != "" {
		return string(id), nil
	}
	if len(t.profiles) == 1 {
		for k := range t.profiles {
			return k, nil
		}
	}
	return "", core.ErrAuthorizationUnavailable
}
func (t *TaskTransport) Run(ctx context.Context, id core.OperationID) error {
	ctx = storage.PeerAdmission(ctx)
	var row p.TaskRecord
	var e error
	recovery := false
	if t.creation != nil {
		row, e = t.node.CompletedTask(ctx, id)
		recovery = e == nil
	}
	if !recovery && t.creation != nil {
		stopped, r, x := t.node.StoppedTask(ctx, id)
		if x == nil {
			_, started, opening, x := t.node.Attempt(ctx, stopped)
			if x != nil {
				return x
			}
			if opening == "" {
				handled, x := t.retireLocal(ctx, stopped, r, started)
				if handled || x != nil {
					return x
				}
			}
		}
	}
	if !recovery {
		row, e = t.node.Task(ctx, id)
	}
	if e != nil {
		return e
	}
	if !recovery && row.Phase == p.TaskWalletConfirmed && !t.keygenReady(row) {
		return nil
	}
	profile, e := t.profile(row.Task.Pair.Devices.Policy.Instance)
	if e != nil {
		return e
	}
	// A rechecks the current policy on reconnect for an already bound wallet.
	// Policy delivery may lag creation, which has its own Owner grant. Sign's
	// separate entry point requires a successful check.
	if !recovery && (row.Phase == p.TaskWalletConfirmed || row.Task.Kind == p.KeygenOnly) {
		check, stop := context.WithTimeout(ctx, handshakeTimeout)
		_ = t.node.EnsurePolicyCurrent(check, row.Task.Pair.PairingID, row.Task.Wallet.WalletID, profile)
		stop()
	}
	if !recovery && row.SessionID != "" {
		old, started, nominated, x := t.node.Attempt(ctx, row)
		if x != nil {
			return x
		}
		renewing := row.Renewal != nil && row.Renewal.PreviousID == row.SessionID
		if old.State != m.Created || renewing {
			if started || (!renewing && (old.State != m.Unknown || !row.Task.RetryOpening)) {
				return core.ErrInvalidTransition
			}
			next := old.Descriptor
			if renewing {
				nominated = row.Renewal.NextID
				next.CreatedAt, next.ExpiresAt = row.Renewal.From, row.Renewal.Until
			}
			if nominated == "" {
				nominated, x = app.NewSessionID(t.entropy)
				if x != nil {
					return x
				}
			}
			next.Scope.SessionID = nominated
			direct, x := NewDirectWebSocketTransport(t.gate, t.peer, t.profiles, row.Task.Pair.PairingID, profile)
			if x != nil {
				return x
			}
			if x = direct.ReplaceUnstarted(ctx, row.SessionID, next); x != nil {
				return x
			}
			row, x = t.node.Task(ctx, id)
			if x != nil {
				return x
			}
		}
	}
	suffix := ""
	if recovery {
		suffix = "/commit"
	}
	ws, stmt, e := t.dialTask(ctx, row, suffix)
	if e != nil {
		return e
	}
	defer ws.CloseNow()
	deadline := minDeadline(time.UnixMilli(int64(stmt.NotAfter)), time.UnixMilli(int64(row.ValidUntil)))
	if recovery {
		deadline = minDeadline(time.UnixMilli(int64(stmt.NotAfter)), time.Now().Add(2*handshakeTimeout))
	}
	execution, end := context.WithDeadline(ctx, deadline)
	defer end()
	if recovery {
		return t.finishLocal(execution, id, socketControl(ws))
	}
	for _, phase := range []p.TaskPhase{p.TaskPeerConfirmed, p.TaskWalletConfirmed} {
		offer, e := t.node.BindingStep(execution, id, phase, nil)
		if e != nil {
			return e
		}
		if e = taskWrite(execution, ws, offer); e != nil {
			return e
		}
		receipt, e := taskRead(execution, ws)
		if e != nil {
			return e
		}
		if _, e = t.node.BindingStep(execution, id, phase, receipt); e != nil {
			return e
		}
	}
	mode, e := taskRead(execution, ws)
	if e != nil {
		return e
	}
	if string(mode) == "BINDINGS_CONFIRMED" {
		return nil
	}
	if string(mode) != "KEYGEN_AVAILABLE" || row.Task.Kind == p.WalletBind || !t.keygenReady(row) {
		return core.ErrAuthorizationUnavailable
	}
	sid := row.SessionID
	if sid == "" && row.Renewal != nil {
		sid = row.Renewal.NextID
	}
	if sid == "" {
		sid, e = app.NewSessionID(t.entropy)
		if e != nil {
			return e
		}
	}
	staged, e := t.node.Stage(execution, id, sid)
	if e != nil {
		return e
	}
	if staged.State != m.Created {
		return core.ErrInvalidTransition
	}
	// Nominate the same immutable descriptor at B before either party admits a round.
	if e = taskWrite(execution, ws, []byte(sid)); e != nil {
		return e
	}
	ackStage, e := taskRead(execution, ws)
	if e != nil {
		return e
	}
	if string(ackStage) != "SESSION_STAGED" {
		return core.ErrScopeMismatch
	}
	pid := row.Task.Pair.PairingID
	open, e := t.gate.LocalBegin(execution, pid, staged.Descriptor)
	if e != nil {
		return e
	}
	handed := false
	defer func() {
		if !handed {
			_ = lost(t.gate, open)
		}
	}()
	proof, e := t.gate.Proof(execution, pid, open)
	if e != nil {
		return e
	}
	raw, e := t.codec.EncodeSignedPeerEnvelope(proof)
	if e != nil {
		return e
	}
	if e = taskWrite(execution, ws, raw); e != nil {
		return e
	}
	raw, e = taskRead(execution, ws)
	if e != nil {
		return e
	}
	ack, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return e
	}
	rec, e := t.gate.LocalAuthenticated(execution, pid, open, stmt, ack)
	if e != nil {
		return e
	}
	c := connection(execution, ws, t.gate, rec, deadline, pid, row.Task.Protected())
	handed = true
	defer c.Close()
	result, e := c.Run(execution, t.algorithm)
	if e == nil && result.State == m.Completed && t.creation != nil {
		return t.finishLocal(execution, id, connectedControl(c))
	}
	if e == nil && result.State != m.Completed {
		return core.ErrInvalidTransition
	}
	return e
}

func (t *TaskTransport) PullPolicy(ctx context.Context, target pairing.PolicyTarget) error {
	profile, e := t.profile(target.PolicyInstance)
	if e != nil {
		return e
	}
	err := t.node.EnsurePolicyCurrent(ctx, target.PairID, target.WalletID, profile)
	// Before the Owner's first installation there is nothing to copy. Poll on
	// the regular schedule so the new policy becomes visible promptly.
	if errors.Is(err, core.ErrPolicySyncPending) {
		return nil
	}
	return err
}
func (t *TaskTransport) keygenReady(row p.TaskRecord) bool {
	if g, ok := t.algorithm.(interface{ Ready(p.TaskRecord) bool }); ok {
		return g.Ready(row)
	}
	return t.algorithm != nil
}
func (t *TaskTransport) CompletionAvailable() bool { return t.creation != nil }
func (t *TaskTransport) AlgorithmAvailable() bool  { return t.algorithm != nil }
func (t *TaskTransport) dialTask(ctx context.Context, row p.TaskRecord, suffix string) (*websocket.Conn, peer.CertificateStatement, error) {
	var zero peer.CertificateStatement
	profile, e := t.profile(row.Task.Pair.Devices.Policy.Instance)
	if e != nil {
		return nil, zero, e
	}
	ep, e := peertls.NewPinnedEndpoints(t.profiles, t.peer)
	if e != nil {
		return nil, zero, e
	}
	call, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	url, client, e := ep.HTTP(call, row.Task.Pair.PairingID, profile)
	if e != nil {
		return nil, zero, e
	}
	defer client.CloseIdleConnections()
	path := taskPath + string(row.Task.ID) + suffix
	ws, resp, e := websocket.Dial(call, "wss"+strings.TrimPrefix(url, "https")+path, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{taskProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return nil, zero, core.ErrAuthenticationUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			ws.CloseNow()
		}
	}()
	ws.SetReadLimit(taskFrameLimit)
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || len(resp.TLS.PeerCertificates) != 1 || ws.Subprotocol() != taskProtocol || len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return nil, zero, core.ErrAuthenticationFailed
	}
	stmt, e := t.peer.VerifyPeerTLS(call, resp.TLS.PeerCertificates[0].Raw)
	if e != nil {
		return nil, zero, e
	}
	if e = checkTaskPeer(row, stmt, row.Task.Pair.Devices.Policy); e != nil {
		return nil, zero, e
	}
	ok = true
	return ws, stmt, nil
}
