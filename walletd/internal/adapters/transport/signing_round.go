package transport

import (
	"context"
	"errors"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"time"

	"github.com/coder/websocket"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

func stageSign(ctx context.Context, g *app.Gate, n *pairing.TaskParticipant, pid string, d m.Descriptor) (m.Record, error) {
	load := func() (m.Record, error) {
		rec, e := n.StoredSession(ctx, d.Scope.SessionID)
		if e != nil {
			return m.Record{}, e
		}
		if rec.Descriptor != d {
			return m.Record{}, core.ErrScopeMismatch
		}
		return rec, nil
	}
	rec, e := load()
	if errors.Is(e, core.ErrNotFound) {
		rec, e = g.Stage(ctx, pid, d, d.ExpiresAt)
		if errors.Is(e, core.ErrAlreadyExists) {
			rec, e = load()
			if errors.Is(e, core.ErrNotFound) {
				return m.Record{}, core.ErrInvalidTransition
			}
		}
		return rec, e
	}
	return rec, e
}

func readSign(ctx context.Context, ws *websocket.Conn) ([]byte, error) {
	step, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	ws.SetReadLimit(signFrameLimit)
	typ, raw, e := ws.Read(step)
	if e != nil {
		op.SignFailure(step, op.FrameRead, e)
		return nil, core.ErrAuthenticationUnavailable
	}
	if typ != websocket.MessageBinary || len(raw) == 0 || len(raw) > signFrameLimit {
		return nil, core.ErrInvalidMessageEncoding
	}
	return append([]byte(nil), raw...), nil
}

func writeSign(ctx context.Context, ws *websocket.Conn, raw []byte) error {
	if len(raw) == 0 || len(raw) > signFrameLimit {
		return core.ErrInvalidArgument
	}
	step, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	if err := ws.Write(step, websocket.MessageBinary, raw); err != nil {
		op.SignFailure(step, op.FrameWrite, err)
		return core.ErrAuthenticationUnavailable
	}
	return nil
}

func (s *signingChannel) RunSign(ctx context.Context, d m.Descriptor) (failure error) {
	op.BindSignSession(ctx, d.Scope.SessionID, time.UnixMilli(int64(d.ExpiresAt)))
	op.SignMark(ctx, op.Opening)
	point := op.Opening
	defer func() { op.SignFailure(ctx, point, failure) }()
	rt := s.client.sign
	if rt == nil {
		return nil
	}
	rec, e := stageSign(ctx, rt.gate, rt.node, s.pair, d)
	if e != nil {
		return e
	}
	if rec.State == m.Completed && rec.Descriptor == d {
		return nil
	}
	if rec.State != m.Created {
		return core.ErrInvalidTransition
	}
	if e = writeSign(ctx, s.ws, []byte(d.Scope.SessionID)); e != nil {
		return e
	}
	ack, e := readSign(ctx, s.ws)
	if e != nil {
		return e
	}
	if string(ack) != "SESSION_STAGED" {
		return core.ErrScopeMismatch
	}
	opening, e := rt.gate.LocalBegin(ctx, s.pair, d)
	if e != nil {
		return e
	}
	handed := false
	defer func() {
		if !handed {
			_ = lost(rt.gate, opening)
		}
	}()
	proof, e := rt.gate.Proof(ctx, s.pair, opening)
	if e != nil {
		return e
	}
	raw, e := s.client.id.EncodeSignedPeerEnvelope(proof)
	if e != nil {
		return e
	}
	if e = writeSign(ctx, s.ws, raw); e != nil {
		return e
	}
	raw, e = readSign(ctx, s.ws)
	if e != nil {
		return e
	}
	env, e := s.client.id.DecodeSignedPeerEnvelope(raw)
	if e != nil || len(s.peerCert) == 0 {
		return core.ErrAuthenticationFailed
	}
	statement, e := s.client.peer.VerifyPeerTLS(ctx, s.peerCert)
	if e != nil {
		return core.ErrAuthenticationFailed
	}
	authed, e := rt.gate.LocalAuthenticated(ctx, s.pair, opening, statement, env)
	if e != nil {
		return e
	}
	deadline, e := rt.gate.Deadline(ctx, authed)
	if e != nil {
		return e
	}
	link := connection(ctx, s.ws, rt.gate, authed, minDeadline(deadline, time.UnixMilli(int64(statement.NotAfter))), s.pair, false)
	handed = true
	defer link.Close()
	point = op.Protocol
	op.SignMark(link.Context(), op.Opened)
	result, e := link.Run(ctx, rt.alg)
	if e != nil {
		return e
	}
	if result.State != m.Completed {
		return core.ErrInvalidTransition
	}
	return nil
}

func (t *TaskTransport) continueSign(ctx context.Context, ws *websocket.Conn, stmt p.CertificateStatement, request string, proof []byte) (failure error) {
	point := op.Opening
	defer func() { op.SignFailure(ctx, point, failure) }()
	if t.sign == nil {
		return nil
	}
	d, e := t.node.SignDescriptor(ctx, request)
	if e != nil {
		return e
	}
	op.BindSignSession(ctx, d.Scope.SessionID, time.UnixMilli(int64(d.ExpiresAt)))
	op.SignMark(ctx, op.Opening)
	raw, e := readSign(ctx, ws)
	if e != nil {
		return e
	}
	if string(raw) != d.Scope.SessionID {
		return core.ErrScopeMismatch
	}
	rec, e := stageSign(ctx, t.gate, t.node, stmt.PairingID, d)
	if e != nil {
		return e
	}
	if rec.State == m.Completed && rec.Descriptor == d {
		return nil
	}
	if rec.State != m.Created {
		return core.ErrInvalidTransition
	}
	if e = writeSign(ctx, ws, []byte("SESSION_STAGED")); e != nil {
		return e
	}
	raw, e = readSign(ctx, ws)
	if e != nil {
		return e
	}
	openProof, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return e
	}
	opening, e := t.gate.PolicyBegin(ctx, stmt.PairingID, d.Scope.SessionID, stmt, openProof)
	if e != nil {
		return e
	}
	handed := false
	defer func() {
		if !handed {
			_ = lost(t.gate, opening)
		}
	}()
	ack, e := t.gate.Proof(ctx, stmt.PairingID, opening)
	if e != nil {
		return e
	}
	authed, e := t.gate.PolicyAuthenticated(ctx, stmt.PairingID, opening)
	if e != nil {
		return e
	}
	raw, e = t.codec.EncodeSignedPeerEnvelope(ack)
	if e != nil {
		return e
	}
	if e = writeSign(ctx, ws, raw); e != nil {
		return e
	}
	deadline, e := t.gate.Deadline(ctx, authed)
	if e != nil {
		return e
	}
	call := pairing.WithSigningProof(ctx, proof)
	link := connection(call, ws, t.gate, authed, minDeadline(deadline, time.UnixMilli(int64(d.ExpiresAt))), stmt.PairingID, false)
	handed = true
	defer link.Close()
	point = op.Protocol
	op.SignMark(link.Context(), op.Opened)
	result, e := link.Run(call, t.sign)
	if e != nil {
		return e
	}
	if result.State != m.Completed {
		return core.ErrInvalidTransition
	}
	return nil
}
