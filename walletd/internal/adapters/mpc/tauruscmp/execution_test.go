package tauruscmp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/example"
)

func TestExecutionIsScopedAndCancelledBeforeStart(t *testing.T) {
	d := descriptor(t)
	one, e := newSession(d, core.RoleLocal)
	if e != nil {
		t.Fatal(e)
	}
	d.Scope.SessionID = strings.Repeat("c", 64)
	two, e := newSession(d, core.RoleLocal)
	if e != nil {
		t.Fatal(e)
	}
	var calls int
	factory := func(p *pool.Pool) protocol.StartFunc {
		calls++
		if p != nil {
			t.Fatal("unexpected background Taurus workers")
		}
		return example.StartXOR(one.self, party.NewIDSlice([]party.ID{one.self, one.other}))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = startExecution(ctx, one, factory); !errors.Is(e, context.Canceled) || calls != 0 {
		t.Fatal("started after cancellation")
	}
	a, e := startExecution(context.Background(), one, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer a.release()
	b, e := startExecution(context.Background(), two, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer b.release()
	first, second := <-a.outgoing, <-b.outgoing
	foreign := *second
	foreign.From = one.other
	current := *first
	current.From = one.other
	if a.handler.CanAccept(&foreign) || !a.handler.CanAccept(&current) {
		t.Fatal("handler did not bind the peer input to the current SSID")
	}
	if a.handler == b.handler || bytes.Equal(first.SSID, second.SSID) {
		t.Fatal("concurrent attempts shared a handler or transcript")
	}
	a.retained = append(a.retained, first)
	b.retained = append(b.retained, second)
	a.release()
	if a.handler != nil || !bytes.Equal(first.Data, make([]byte, len(first.Data))) || b.handler == nil || bytes.Equal(second.Data, make([]byte, len(second.Data))) {
		t.Fatal("session teardown crossed ownership")
	}
}
