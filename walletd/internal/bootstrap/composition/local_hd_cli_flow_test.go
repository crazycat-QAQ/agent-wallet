//go:build agentcli && (linux || darwin)

package composition

import (
	"context"
	"encoding/hex"
	"encoding/json"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestRemoteLocalHDCLIFlow(t *testing.T) {
	f := pairedPeerPair(t)
	runOwnerClientFixture(t, f, "local_hd.mjs", nil)
}

func TestOwnerChangesMPCPasswordsIndependently(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	if e := creationEndpoint(t, f, a, b, nil).Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	runOwnerClientFixture(t, f, "mpc_password.mjs", map[string]any{"wallet": q.Wallet.WalletID})
}

func TestOwnerRefreshCLIFlow(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	ctx, stop := context.WithCancel(storage.PeerAdmission(context.Background()))
	defer stop()
	link := creationEndpoint(t, f, a, b, nil)
	if e := link.Run(ctx, q.ID); e != nil {
		t.Fatal(e)
	}
	old, _, _ := storedCandidate(t, f.a, q)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		unlockActiveTestWallet(t, h, q, old.ConfigID, "refresh-cli")
	}
	codec, _ := cc.NewPairingCodec()
	bind, e := codec.EncodeWalletBinding(q.Wallet)
	if e != nil {
		t.Fatal(e)
	}
	body, e := codec.EncodeOwnerTask(q)
	if e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() {
		timer := time.NewTicker(80 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				result <- ctx.Err()
				return
			case <-timer.C:
			}
			aa, e := f.a.provider.(taskHost).TaskParticipant().PendingRefresh(ctx, "", 1)
			if e != nil || len(aa) == 0 {
				continue
			}
			bb, e := f.b.provider.(taskHost).TaskParticipant().PendingRefresh(ctx, "", 1)
			if e != nil || len(bb) == 0 || aa[0] != bb[0] {
				continue
			}
			result <- link.RunRefresh(ctx, aa[0])
			return
		}
	}()
	defer func() {
		stop()
		if e := <-result; e != nil {
			t.Errorf("refresh coordinator: %v", e)
		}
	}()
	runOwnerClientFixture(t, f, "refresh.mjs", map[string]any{"wallet": q.Wallet.WalletID, "task": q.ID, "binding": bind, "body": body, "pair": q.Pair.PairingID, "expires": q.Wallet.ExpiresAt, "root": hex.EncodeToString(old.RootPublic[:]), "chain": hex.EncodeToString(old.ChainHash[:]), "source": hex.EncodeToString(old.ConfigID[:])})
}

func TestOwnerReauthorizeCLIFlow(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	c := storage.PeerAdmission(context.Background())
	broken := creationEndpoint(t, f, failFirstRound{a}, failFirstRound{b}, nil)
	if e := broken.Run(c, q.ID); e == nil {
		t.Fatal("spent grant unexpectedly succeeded")
	}
	var err error
	for i := 0; i < 10; i++ {
		if err = broken.Run(c, q.ID); err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, proof := signOwnerTask(t, q)
	runRenewalFixture(t, f, q, body, proof, "reauthorize")
	if e := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
		t.Fatal("authorized successor", e)
	}
	local, wa, ra := storedCandidate(t, f.a, q)
	peer, wb, rb := storedCandidate(t, f.b, q)
	if wa != core.WalletActive || wb != core.WalletActive || ra.Descriptor.Scope.SessionID != rb.Descriptor.Scope.SessionID ||
		local.ConfigID != peer.ConfigID || local.RootPublic != peer.RootPublic {
		t.Fatal("CLI-authorized successor did not activate the same wallet on both nodes")
	}
}

func TestOwnerTaskRenewCLIFlow(t *testing.T) {
	start := time.Now().UTC().Add(-3 * time.Second)
	var frozen atomic.Int64
	frozen.Store(start.UnixMilli())
	f, q := taskFixtureWithClock(t, func() time.Time {
		if ms := frozen.Load(); ms != 0 {
			return time.UnixMilli(ms).UTC()
		}
		return time.Now().UTC()
	})
	q.IssuedAt = identity.MessageTime(start.UnixMilli())
	q.ExpiresAt = q.IssuedAt + 2000
	body, proof := signOwnerTask(t, q)
	if code, raw := f.a.call(t, f.a.client, "POST", "/v1/admin/tasks:submit", body, proof, ""); code != 200 {
		t.Fatal(code, string(raw))
	}
	frozen.Store(0)
	runRenewalFixture(t, f, q, body, proof, "renew")
}

func runRenewalFixture(t *testing.T, f *peerPairFixture, q pairing.OwnerTask, body []byte, proof identity.SignedOwnerCommand, mode string) {
	t.Helper()
	codec, _ := cc.NewPairingCodec()
	bind, e := codec.EncodeWalletBinding(q.Wallet)
	if e != nil {
		t.Fatal(e)
	}
	id, _ := cc.New()
	sig, e := id.EncodeSignedOwnerCommand(proof)
	if e != nil {
		t.Fatal(e)
	}
	runOwnerClientFixture(t, f, "renew_task.mjs", map[string]any{"mode": mode, "id": q.ID, "kind": q.Kind, "body": body, "proof": sig, "digest": hex.EncodeToString(proof.Message.Header.BodyHash[:]), "binding": bind, "expires": q.Wallet.ExpiresAt, "wallet": q.Wallet.WalletID, "pair": q.Pair.PairingID})
}

func runOwnerClientFixture(t *testing.T, f *peerPairFixture, script string, fixture map[string]any) {
	t.Helper()
	c := context.Background()
	var pins []map[string]any
	for i, h := range []*pairingHTTP{f.a, f.b} {
		h.ensurePin(t)
		opts, _ := ownerTestTLS(t, h)
		var server *ownerhttps.Server
		var e error
		if i == 0 {
			server, e = h.localNode.StartOwnerHTTPS(c, opts)
		} else {
			server, e = h.policyNode.StartOwnerHTTPS(c, opts)
		}
		if e != nil {
			t.Fatal(e)
		}
		defer server.Close(c)
		node := map[string]any{"pin": h.pin, "url": "https://" + server.Address(), "ca": opts.CertificateFile}
		e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			if script == "refresh.mjs" {
				ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: fixture["wallet"].(core.WalletID)}
				wallet, e := tx.Wallets().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				mat, e := tx.MPCConfigs().Active(tx.Context(), ref)
				if e != nil {
					return e
				}
				node["wallet_version"] = wallet.Version
				node["backup"] = hex.EncodeToString(mat.Backup[:])
			}
			head, e := tx.Replay().GetOwnerHead(tx.Context(), h.f.cfg.InstanceID)
			node["sequence"], node["hash"] = head.Sequence, hex.EncodeToString(head.CommandHash[:])
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		pins = append(pins, node)
	}
	root := t.TempDir()
	path := filepath.Join(root, "fixture.json")
	if fixture == nil {
		fixture = map[string]any{}
	}
	fixture["nodes"] = pins
	fixture["socket"] = f.a.f.cfg.ListenAddress
	raw, e := json.Marshal(fixture)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("node", "../../../../cli/tests/integration/"+script, path)
	cmd.Env = append(os.Environ(), "NODE_NO_WARNINGS=1", "XDG_DATA_HOME="+root, "XDG_CONFIG_HOME="+root)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("remote lifecycle: %v %s", e, out)
	}
}
