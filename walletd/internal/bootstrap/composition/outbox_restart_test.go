//go:build linux || darwin

package composition

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"sync/atomic"
	"testing"
	"time"
)

type auditAckFault struct {
	*transport.SigningClient
	drop atomic.Bool
	lost atomic.Bool
}

func (f *auditAckFault) Call(c context.Context, pair, profile string, q p.PeerRequest) (p.Result, error) {
	if q.Body.Action == p.AuditAck && f.drop.CompareAndSwap(true, false) {
		f.lost.Store(true)
		return p.Result{}, core.ErrAuthenticationUnavailable
	}
	return f.SigningClient.Call(c, pair, profile, q)
}
func TestW1SettlementNotificationSurvivesPolicyRestart(t *testing.T) {
	runMPCSign(t, true, "outbox-restart")
}
func assertOutboxPending(t *testing.T, f *peerPairFixture, chain audit.Chain, id string) {
	t.Helper()
	e := f.b.s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error {
		for _, d := range []outbox.Destination{{ID: "policy-events", Kind: outbox.CLI}, {ID: outbox.PeerAudit, Kind: outbox.Mirror}} {
			item, e := tx.Outbox().Get(tx.Context(), outbox.Ref{Chain: chain, EventID: id, Destination: d})
			if e != nil {
				return e
			}
			if item.State != outbox.Ready || item.Generation != 0 {
				return core.ErrInvalidTransition
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal("expected committed unsent settlement", e)
	}
}
func exerciseAuditReplay(t *testing.T, f *peerPairFixture, chain audit.Chain, id string, fault *auditAckFault) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	fault.drop.Store(true)
	n := f.a.provider.(taskHost).TaskParticipant()
	registry, e := workers.Start(c, f.a.s, f.a.f.cfg.InstanceID, 1, workers.AuditMirror(n))
	if e != nil {
		t.Fatal(e)
	}
	defer registry.Close()
	mirror := outbox.Ref{Chain: chain, Destination: outbox.Destination{ID: outbox.PeerAudit, Kind: outbox.Mirror}, EventID: id}
	cli := mirror
	cli.Destination = outbox.Destination{ID: "policy-events", Kind: outbox.CLI}
	end := time.Now().Add(75 * time.Second)
	var original audit.SignedEvent
	for {
		e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			var e error
			original, e = tx.Audits().Get(tx.Context(), chain, id)
			if e != nil {
				return e
			}
			for _, key := range []outbox.Ref{cli, mirror} {
				item, e := tx.Outbox().Get(tx.Context(), key)
				if e != nil {
					return e
				}
				if item.State != outbox.Delivered || key == mirror && item.Generation < 2 {
					return core.ErrNotFound
				}
			}
			got, e := tx.Outbox().Received(tx.Context(), chain.Wallet, cli)
			if e != nil || got.Signed != original {
				return core.ErrScopeMismatch
			}
			return nil
		})
		if e == nil {
			break
		}
		if !errors.Is(e, core.ErrNotFound) || time.Now().After(end) {
			t.Fatal("delivery did not converge", e, fault.lost.Load())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !fault.lost.Load() {
		t.Fatal("missing lost Ack")
	}
	local := core.WalletRef{InstanceID: f.a.f.cfg.InstanceID, WalletID: chain.Wallet.WalletID}
	e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		got, e := tx.Outbox().Received(tx.Context(), local, mirror)
		if e != nil || got.Signed != original {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		t.Fatal("mirror changed event", e)
	}
	wire, e := json.Marshal(mirror)
	if e != nil {
		t.Fatal(e)
	}
	cmd := p.Command{Action: p.AuditDeliveryRead, Instance: local.InstanceID, Environment: chain.Environment, WalletID: local.WalletID, PairingID: f.pair, Version: 1, OperationID: "read-original-settlement", Payload: wire}
	code, result, body := cancelOwnerCall(t, f.a, cmd)
	var seen outbox.Envelope
	if code != 200 || json.Unmarshal(result.Payload, &seen) != nil || seen.Signed != original {
		t.Fatal("Owner mirror read", code, string(body))
	}

}
