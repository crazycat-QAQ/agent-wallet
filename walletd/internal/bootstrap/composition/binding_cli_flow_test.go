//go:build agentcli && (linux || darwin)

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestBindingCLIFlow(t *testing.T) {
	for _, mode := range []string{"local", "mpc", "mpc-expired", "mpc-wait"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("NODE_NO_WARNINGS", "1")
			var f *peerPairFixture
			c := storage.PeerAdmission(context.Background())
			params := map[string]any{}
			var wallet pairing.WalletPeerBinding
			var nodes []*pairingHTTP
			if mode != "local" {
				var q pairing.OwnerTask
				f, q = protectedTask(t)
				a, b := nodesFor(f)
				if e := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
					t.Fatal(e)
				}
				wallet = q.Wallet
				params["pair"] = f.pair
				params["clean"] = mode == "mpc-wait"
				params["undelivered"] = mode == "mpc-expired"
				nodes = []*pairingHTTP{f.a, f.b}
			} else {
				f = pairedPeerPair(t)
				nodes = []*pairingHTTP{f.a}
				codec, _ := cc.NewManagementCodec()
				id, _ := cc.New()
				local := managementFixture{n: f.a.localNode, s: f.a.s.(*sqlite.Store), cfg: f.a.f, c: codec, id: id, owner: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32)), password: managementTestSecret(t, "fixture-password"), recovery: managementTestSecret(t, "01234567890123456789012345678901")}
				ready, pkg := local.ready(t, local.stage(t, "w1-create"))
				wallet.WalletID = ready.Wallet.WalletID
				wallet.KeyRef = ready.Wallet.KeyRef
				params["creation"] = ready.Wallet.CreationID
				params["version"] = ready.Wallet.Version
				h := pkg.Hash()
				params["package"] = hex.EncodeToString(h[:])
			}
			params["socket"] = f.a.f.cfg.ListenAddress
			params["env"] = f.a.f.cfg.Environment
			raw, _, _ := mpcManifest(t, f, wallet, 1, policy.ManifestHash{})
			codec, _ := cc.NewPolicyManifestCodec()
			signed, _ := codec.DecodeSignedManifest(raw)
			fields := signed.Manifest.Fields()
			fields.Agent.Scopes = append([]string{"transaction.cancel-own"}, fields.Agent.Scopes...)
			current, err := policy.NewManifest(fields)
			if err != nil {
				t.Fatal(err)
			}
			manifest, _ := codec.EncodeManifest(current)
			params["manifest"] = base64.StdEncoding.EncodeToString(manifest)
			params["wallet"] = wallet.WalletID
			var pins []map[string]any
			for i, h := range nodes {
				o, _ := ownerTestTLS(t, h)
				var server *ownerhttps.Server
				var e error
				if i == 0 {
					server, e = h.localNode.StartOwnerHTTPS(c, o)
				} else {
					server, e = h.policyNode.StartOwnerHTTPS(c, o)
				}
				if e != nil {
					t.Fatal(e)
				}
				defer server.Close(c)
				pin := map[string]any{"alias": []string{"A", "B"}[i], "role": h.f.cfg.NodeRole, "instance": h.f.cfg.InstanceID, "url": "https://" + server.Address(), "ca": o.CertificateFile}
				e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
					head, e := tx.Replay().GetOwnerHead(tx.Context(), h.f.cfg.InstanceID)
					pin["sequence"] = head.Sequence
					pin["hash"] = hex.EncodeToString(head.CommandHash[:])
					return e
				})
				if e != nil {
					t.Fatal(e)
				}
				pins = append(pins, pin)
			}
			params["nodes"] = pins
			root := t.TempDir()
			path := filepath.Join(root, "fixture.json")
			in, e := json.Marshal(params)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path, in, 0600); e != nil {
				t.Fatal(e)
			}
			run := func(stage string) {
				t.Helper()
				cmd := exec.Command("node", "../../../../cli/tests/integration/binding_flow.mjs", path, stage)
				cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+root, "XDG_CONFIG_HOME="+root)
				if out, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("%s: %v %s", stage, e, out)
				}
			}
			run("bind")
			unsealRotated := func() {
				if err := f.a.localNode.InstallStartupLease(c, pairingUnlock(t, f.a.f)); err != nil {
					t.Fatal(err)
				}
				if mode != "local" {
					if err := f.b.policyNode.InstallStartupLease(c, pairingUnlock(t, f.b.f)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if mode == "local" {
				run("rotate")
				unsealRotated()
				run("renew-local")
			}
			if mode != "local" {
				if mode != "mpc-wait" {
					time.Sleep(61 * time.Second) // the original Agent possession proof must already be expired
					if mode == "mpc-expired" {
						run("renew")
					} else {
						run("resume")
					}
				}
				id, _ := cc.New()
				pc, _ := cc.NewPeeringCodec()
				s, e := peertls.Start(c, "127.0.0.1:0", f.b.provider, pc, id)
				if e != nil {
					t.Fatal(e)
				}
				defer s.Close(c)
				caller, e := peertls.NewClient(map[string]string{"policy": "https://" + s.Address()}, f.a.provider, pc, id)
				if e != nil {
					t.Fatal(e)
				}
				if e = f.a.localNode.management.InstallPeerCaller(caller); e != nil {
					t.Fatal(e)
				}
				if e = f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, wallet.WalletID, "policy"); e != nil {
					t.Fatal(e)
				}
				run("list")
				if mode == "mpc-wait" {
					run("extend")
					if e = f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, wallet.WalletID, "policy"); e != nil {
						t.Fatal(e)
					}
					run("extended")
					run("rotate")
					unsealRotated()
					run("extend-rotated")
					if e = f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, wallet.WalletID, "policy"); e != nil {
						t.Fatal(e)
					}
					run("extended-rotated")
					run("list")
				}
			}
		})
	}
}
