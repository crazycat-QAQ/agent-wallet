package transport

import (
	"context"
	"github.com/coder/websocket"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type taskControl struct {
	read  func(context.Context) ([]byte, error)
	write func(context.Context, []byte) error
}

func socketControl(ws *websocket.Conn) taskControl {
	return taskControl{func(ctx context.Context) ([]byte, error) { return taskRead(ctx, ws) }, func(ctx context.Context, b []byte) error { return taskWrite(ctx, ws, b) }}
}
func connectedControl(c *Connection) taskControl {
	return taskControl{c.frames.receive, func(ctx context.Context, b []byte) error { return c.frames.send(ctx, append([]byte(nil), b...), nil) }}
}
func (t *TaskTransport) finishLocal(ctx context.Context, id core.OperationID, link taskControl) error {
	if e := t.node.PrepareCreation(ctx, id, t.creation); e != nil {
		return e
	}
	ready, e := t.node.CreationReceipt(ctx, id, pairing.CreateReady, nil, t.creation)
	if e != nil {
		return e
	}
	if e = link.write(ctx, ready); e != nil {
		return e
	}
	remote, e := link.read(ctx)
	if e != nil {
		return e
	}
	commit, e := t.node.CreationReceipt(ctx, id, pairing.CreateCommitting, remote, t.creation)
	if e != nil {
		return e
	}
	if e = link.write(ctx, commit); e != nil {
		return e
	}
	receipt, e := link.read(ctx)
	if e != nil {
		return e
	}
	_, e = t.node.CreationReceipt(ctx, id, pairing.CreateCommitted, receipt, t.creation)
	return e
}
func (t *TaskTransport) finishPolicy(ctx context.Context, id core.OperationID, link taskControl) error {
	remote, e := link.read(ctx)
	if e != nil {
		return e
	}
	if e := t.node.PrepareCreation(ctx, id, t.creation); e != nil {
		return e
	}
	ready, e := t.node.CreationReceipt(ctx, id, pairing.CreateReady, nil, t.creation)
	if e != nil {
		return e
	}
	if e = t.node.CheckPeerReady(ctx, id, remote, ready); e != nil {
		return e
	}
	if e = link.write(ctx, ready); e != nil {
		return e
	}
	commit, e := link.read(ctx)
	if e != nil {
		return e
	}
	receipt, e := t.node.CreationReceipt(ctx, id, pairing.CreateCommitted, commit, t.creation)
	if e != nil {
		return e
	}
	return link.write(ctx, receipt)
}
