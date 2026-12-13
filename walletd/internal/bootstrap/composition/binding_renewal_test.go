//go:build linux || darwin

package composition

import (
	"context"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRenewBindingWithOutstandingNonceNine(t *testing.T) { runMPCSign(t, true, "binding-renewal") }

func rejectUncertainRenewal(t *testing.T, f *peerPairFixture, q pairing.OwnerTask, config [32]byte) {
	t.Helper()
	c, _ := cc.NewPairingCodec()
	next := q.Wallet
	next.PreviousHash, _ = c.HashWalletBinding(q.Wallet)
	next.Version++
	next.ExpiresAt += 600000
	wire, e := c.EncodeWalletBinding(next)
	if e != nil {
		t.Fatal(e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		cmd := peering.Command{Environment: q.Pair.Environment, Instance: h.f.cfg.InstanceID, PairingID: f.pair, WalletID: next.WalletID, Version: next.Version, OperationID: "uncertain-renew", Action: peering.BindingRenewPrepare, Payload: append(append([]byte{}, config[:]...), wire...)}
		code, _, body := peerOwnerCall(t, h, cmd, "instance.peer.wallet.binding.renew.prepare")
		if code == 200 || !strings.Contains(string(body), "COMMIT_UNKNOWN") {
			t.Fatalf("unresolved %s: %d %s", h.f.cfg.NodeRole, code, body)
		}
	}
}
func renewTestBinding(t *testing.T, f *peerPairFixture, q pairing.OwnerTask, config [32]byte, op string) pairing.WalletPeerBinding {
	t.Helper()
	codec, _ := cc.NewPairingCodec()
	next := q.Wallet
	next.PreviousHash, _ = codec.HashWalletBinding(q.Wallet)
	next.Version++
	next.ExpiresAt += 7200000
	raw, e := codec.EncodeWalletBinding(next)
	if e != nil {
		t.Fatal(e)
	}
	nodes := []*pairingHTTP{f.a, f.b}
	var receipts [2][]byte
	for _, action := range []peering.Action{peering.BindingRenewPrepare, peering.BindingRenewCommit} {
		for i, node := range nodes {
			payload := append(append([]byte{}, config[:]...), raw...)
			if action == peering.BindingRenewCommit {
				payload = receipts[1-i]
			}
			cmd := peering.Command{Environment: q.Pair.Environment, Instance: node.f.cfg.InstanceID, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: next.Version, OperationID: core.OperationID(op + "-" + string(action)), Action: action, Payload: payload}
			code, result, body := peerOwnerCall(t, node, cmd, identity.APIAction("instance.peer."+string(action)))
			if code != 200 {
				t.Fatalf("%s %s: %d %s", action, node.f.cfg.NodeRole, code, body)
			}
			if action == peering.BindingRenewPrepare {
				receipts[i] = result.Receipt
			}
		}
	}
	return next
}

func TestOwnerRenewsExpiredWalletBinding(t *testing.T) {
	var delta atomic.Int64
	f, q := taskFixtureWithClock(t, func() time.Time { return time.Now().Add(time.Duration(delta.Load())) })
	q = deliverProtected(t, f, q)
	a, b := nodesFor(f)
	c := storage.PeerAdmission(context.Background())
	if e := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	cap, _, _ := storedCandidate(t, f.a, q)
	delta.Store(int64(time.Hour + time.Minute))
	old := q.Wallet
	q.Wallet = renewTestBinding(t, f, q, cap.ConfigID, "expired")
	if q.Wallet.Version != old.Version+1 || q.Wallet.PreviousHash == (identity.MessageDigest{}) {
		t.Fatal("missing continuation")
	}
}
