package transport

import (
	"context"
	"encoding/json"

	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"strings"
	"time"
)

func (t *TaskTransport) refreshFinish(c context.Context, id string, local bool, link taskControl) error {
	for step := 1; step <= m.RefreshDone; step++ {
		if (step%2 == 1) == local {
			v, e := t.node.RefreshStatement(c, id, step, nil)
			if e != nil {
				return e
			}
			raw, e := json.Marshal(v)
			if e != nil {
				return e
			}
			if e = link.write(c, raw); e != nil {
				return e
			}
		} else {
			raw, e := link.read(c)
			if e != nil {
				return e
			}
			var v m.RefreshStatement
			if json.Unmarshal(raw, &v) != nil {
				return core.ErrInvalidMessageEncoding
			}
			if _, e = t.node.RefreshStatement(c, id, step, &v); e != nil {
				return e
			}
		}
	}
	return nil
}
func (t *TaskTransport) RunRefresh(ctx context.Context, id string) error {
	return t.runRefresh(ctx, id, false)
}
func (t *TaskTransport) ResumeRefresh(ctx context.Context, id string) error {
	return t.runRefresh(ctx, id, true)
}
func (t *TaskTransport) runRefresh(ctx context.Context, id string, receiptsOnly bool) error {
	ctx = storage.PeerAdmission(ctx)
	v, e := t.node.RefreshOperation(ctx, id)
	if e != nil {
		return e
	}
	if v.Statements[5].Step != 0 {
		return nil
	}
	r, e := t.node.StoredSession(ctx, id)
	if e != nil {
		return e
	}
	row, e := t.node.RefreshTask(ctx, v)
	if e != nil {
		return e
	}
	if r.State != m.Created {
		if r.State != m.Completed && r.State != m.Unknown {
			return core.ErrInvalidTransition
		}
		ws, cert, e := t.dialTask(ctx, row, "/refresh/"+id)
		if e != nil {
			return e
		}
		defer ws.CloseNow()
		c, stop := context.WithDeadline(ctx, minDeadline(time.Now().Add(time.Minute), time.UnixMilli(int64(cert.NotAfter))))
		defer stop()
		return t.refreshFinish(c, id, true, socketControl(ws))
	}
	if receiptsOnly {
		return core.ErrInvalidTransition
	}
	if e = t.node.CanOpenRefresh(ctx, v); e != nil {
		return e
	}
	ws, stmt, e := t.dialTask(ctx, row, "/refresh/"+id+"/run")
	if e != nil {
		return e
	}
	defer ws.CloseNow()
	alg, e := t.node.RefreshAlgorithm(ctx, v)
	if e != nil {
		return e
	}
	opening, e := t.gate.LocalBegin(ctx, v.Grant.Body.PairingID, v.Descriptor)
	if e != nil {
		return e
	}
	handed := false
	defer func() {
		if !handed {
			_ = lost(t.gate, opening)
		}
	}()
	proof, e := t.gate.Proof(ctx, v.Grant.Body.PairingID, opening)
	if e != nil {
		return e
	}
	raw, e := t.codec.EncodeSignedPeerEnvelope(proof)
	if e != nil {
		return e
	}
	if e = taskWrite(ctx, ws, raw); e != nil {
		return e
	}
	raw, e = taskRead(ctx, ws)
	if e != nil {
		return e
	}
	ack, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return e
	}
	rec, e := t.gate.LocalAuthenticated(ctx, v.Grant.Body.PairingID, opening, stmt, ack)
	if e != nil {
		return e
	}
	return t.runRefreshRounds(ctx, ws, stmt, v, rec, alg, true, &handed)
}
func (t *TaskTransport) runRefreshRounds(c context.Context, ws *websocket.Conn, cert peer.CertificateStatement, v storage.RefreshOperation, rec m.Record, alg mpc.Protocol, local bool, handed *bool) error {
	deadline := minDeadline(time.UnixMilli(int64(cert.NotAfter)), time.UnixMilli(int64(v.Descriptor.ExpiresAt)))
	link := connection(c, ws, t.gate, rec, deadline, v.Grant.Body.PairingID, false)
	*handed = true
	defer link.Close()
	res, e := link.Run(c, alg)
	if e != nil {
		return e
	}
	if res.State != m.Completed {
		return core.ErrInvalidTransition
	}
	return t.refreshFinish(c, v.Descriptor.Scope.SessionID, local, connectedControl(link))
}
func (t *TaskTransport) refreshPeer(life context.Context, w http.ResponseWriter, r *http.Request, stmt peer.CertificateStatement) bool {
	key, suffix, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, taskPath), "/refresh/")
	if !ok {
		return false
	}
	id, start := strings.CutSuffix(suffix, "/run")
	deny := func() { http.Error(w, "unavailable", 403) }
	if !m.ValidSessionID(id) || !upgradeHeaders(r, taskProtocol) || r.TLS == nil {
		deny()
		return true
	}
	ctx := storage.PeerAdmission(r.Context())
	v, e := t.node.RefreshOperation(ctx, id)
	if e != nil || string(v.Creation) != key {
		deny()
		return true
	}
	row, e := t.node.RefreshTask(ctx, v)
	if e != nil || checkTaskPeer(row, stmt, row.Task.Pair.Devices.Local) != nil {
		deny()
		return true
	}
	if start {
		if e = t.node.CanOpenRefresh(ctx, v); e != nil {
			deny()
			return true
		}
		rec, e := t.node.StoredSession(ctx, id)
		if e != nil || rec.State != m.Created {
			deny()
			return true
		}
	}
	ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{taskProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return true
	}
	defer ws.CloseNow()
	ws.SetReadLimit(taskFrameLimit)
	c, stop := context.WithDeadline(storage.PeerAdmission(life), minDeadline(time.Now().Add(time.Minute), time.UnixMilli(int64(stmt.NotAfter))))
	defer stop()
	if start {
		call := storage.PeerAdmission(life)
		raw, e := taskRead(c, ws)
		if e != nil {
			return true
		}
		proof, e := t.codec.DecodeSignedPeerEnvelope(raw)
		if e != nil {
			return true
		}
		pid := v.Grant.Body.PairingID
		opening, e := t.gate.PolicyBegin(c, pid, id, stmt, proof)
		if e != nil {
			return true
		}
		handed := false
		defer func() {
			if !handed {
				_ = lost(t.gate, opening)
			}
		}()
		ack, e := t.gate.Proof(c, pid, opening)
		if e != nil {
			return true
		}
		rec, e := t.gate.PolicyAuthenticated(c, pid, opening)
		if e != nil {
			return true
		}
		raw, e = t.codec.EncodeSignedPeerEnvelope(ack)
		if e != nil || taskWrite(c, ws, raw) != nil {
			return true
		}
		alg, e := t.node.RefreshAlgorithm(call, v)
		if e != nil {
			return true
		}
		_ = t.runRefreshRounds(call, ws, stmt, v, rec, alg, false, &handed)
		return true
	}
	_ = t.refreshFinish(c, id, false, socketControl(ws))
	return true
}
