//go:build linux || darwin

package composition

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
)

// Lose the runner's completion notification after its real result is sealed.
// The first Confirm and its replay must both succeed from that checkpoint.
func TestW1LostSignCompletionReadsSealedResult(t *testing.T) { runMPCSign(t, true, "lost-completion") }

type lostCompletionClient struct {
	*transport.SigningClient
	completions   atomic.Int32
	resultOffline atomic.Bool
}

func (d *lostCompletionClient) DialSigning(ctx context.Context, pair, remote, request string) (peer.SigningChannel, error) {
	ch, err := d.SigningClient.DialSigning(ctx, pair, remote, request)
	if err != nil {
		return nil, err
	}
	return completionChannel{ch, d}, nil
}

func (d *lostCompletionClient) DialResult(ctx context.Context, pair, remote, req string) (peer.ResultChannel, error) {
	if d.resultOffline.Load() {
		return nil, core.ErrAuthenticationUnavailable
	}
	return d.SigningClient.DialResult(ctx, pair, remote, req)
}

type completionChannel struct {
	peer.SigningChannel
	owner *lostCompletionClient
}

func (ch completionChannel) RunSign(ctx context.Context, d m.Descriptor) error {
	runner := ch.SigningChannel.(interface {
		RunSign(context.Context, m.Descriptor) error
	})
	if err := runner.RunSign(ctx, d); err != nil {
		return err
	}
	ch.owner.completions.Add(1)
	return core.ErrSigningUncertain
}
