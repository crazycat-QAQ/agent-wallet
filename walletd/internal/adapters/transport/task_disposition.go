package transport

import (
	"context"
	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const began = "START_ALLOCATED"
const unopened = "NO_START"

func (t *TaskTransport) retireLocal(ctx context.Context, row p.TaskRecord, r m.Record, started bool) (handled bool, err error) {
	ws, _, e := t.dialTask(ctx, row, "/disposition")
	if e != nil {
		return true, e
	}
	defer ws.CloseNow()
	if e = taskWrite(ctx, ws, []byte(r.Descriptor.Scope.SessionID)); e != nil {
		return true, e
	}
	b, e := taskRead(ctx, ws)
	if e != nil {
		return true, e
	}
	if string(b) != began && string(b) != unopened {
		return true, core.ErrInvalidMessageEncoding
	}
	if !started && string(b) == unopened {
		return false, nil
	} // the existing two-signature opening fence applies
	next, e := mpcsession.NewSessionID(t.entropy)
	if e != nil {
		return true, e
	}
	local, e := t.node.Nominate(ctx, r, next)
	if e != nil {
		return true, e
	}
	raw, e := local.Nomination.Encode()
	if e != nil {
		return true, e
	}
	if e = taskWrite(ctx, ws, raw); e != nil {
		return true, e
	}
	proof, e := t.codec.EncodeSignedPeerEnvelope(local.Proof)
	if e != nil {
		return true, e
	}
	if e = taskWrite(ctx, ws, proof); e != nil {
		return true, e
	}
	raw, e = taskRead(ctx, ws)
	if e != nil {
		return true, e
	}
	other, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return true, e
	}
	return true, t.node.AcceptDisposition(ctx, r, storage.ConfigDisposition{Nomination: local.Nomination, Proof: other})
}
func (t *TaskTransport) retirePolicy(ctx context.Context, ws *websocket.Conn, row p.TaskRecord) error {
	sid, e := taskRead(ctx, ws)
	if e != nil {
		return e
	}
	if string(sid) != row.SessionID {
		return core.ErrScopeMismatch
	}
	if e = t.node.StopProbedOpening(ctx, row.Task.ID, string(sid)); e != nil {
		return e
	}
	r, started, _, e := t.node.Attempt(ctx, row)
	if e != nil {
		return e
	}
	status := unopened
	if started {
		status = began
	}
	if e = taskWrite(ctx, ws, []byte(status)); e != nil {
		return e
	}
	raw, e := taskRead(ctx, ws)
	if e != nil {
		return e
	}
	n, e := peer.DecodeKeygenNomination(raw)
	if e != nil {
		return e
	}
	raw, e = taskRead(ctx, ws)
	if e != nil {
		return e
	}
	proof, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return e
	}
	// Authenticate A's proposed retirement before B irrevocably signs that successor.
	if e = t.node.CheckDisposition(ctx, r, storage.ConfigDisposition{Nomination: n, Proof: proof}); e != nil {
		return e
	}
	own, e := t.node.Nominate(ctx, r, n.NextID)
	if e != nil {
		return e
	}
	if e = t.node.AcceptDisposition(ctx, r, storage.ConfigDisposition{Nomination: n, Proof: proof}); e != nil {
		return e
	}
	out, e := t.codec.EncodeSignedPeerEnvelope(own.Proof)
	if e != nil {
		return e
	}
	return taskWrite(ctx, ws, out)
}
