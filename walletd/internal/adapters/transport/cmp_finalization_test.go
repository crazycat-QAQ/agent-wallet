package transport

import (
	"context"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"testing"
	"time"
)

func TestCMPPeerWaitAndFinalizationUseOriginalSessionDeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Minute))
	defer cancel()
	for _, kind := range []m.OperationKind{m.Keygen, m.Sign, m.Refresh} {
		wait := peerResponseWindow(kind, kind == m.Keygen)
		if wait != idleTimeout {
			t.Fatal("socket idle would cancel local computation", kind)
		}
		if duration := normalCloseWindow(ctx, wait); duration <= drainTimeout || duration > time.Minute {
			t.Fatal("lost original result finalization window", duration)
		}
	}
	if peerResponseWindow(m.Keygen, false) != 0 || normalCloseWindow(ctx, 0) != drainTimeout || normalCloseWindow(context.Background(), idleTimeout) != drainTimeout {
		t.Fatal("unbounded legacy or test connection")
	}
}
