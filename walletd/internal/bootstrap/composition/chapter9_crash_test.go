//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type peerCrashSnapshot struct {
	Body  model.Command
	Proof identity.SignedOwnerCommand
}

func TestChapter9ProcessHelper(t *testing.T) {
	if os.Getenv("AW_CH9_CRASH_HELPER") != "1" {
		return
	}
	f := readyPeerPairWith(t, "commit-kill")
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "killed-pair-connect", Profile: "policy"}
	codec, _ := canonical.NewPeeringCodec()
	hash, _ := codec.HashPeerCommand(q)
	proof := pairingProof(t, f.a.s, f.a.f, identity.ActionPeerConnect, string(q.OperationID), hash)
	snapshot, e := json.Marshal(peerCrashSnapshot{q, proof})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(os.Getenv("AW_CH9_CRASH_ROOT"), "snapshot.json"), snapshot, 0600); e != nil {
		t.Fatal(e)
	}
	raw, _ := codec.EncodePeerCommand(q)
	f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	t.Fatal("parent did not kill the child at the durable peer boundary")
}
func TestChapter9SIGKILLRecoversSamePairingCommit(t *testing.T) {
	root, e := os.MkdirTemp("/tmp", "aw9-kill-")
	if e != nil {
		t.Fatal(e)
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	command := exec.Command(os.Args[0], "-test.run=^TestChapter9ProcessHelper$", "-test.timeout=180s")
	command.Env = append(os.Environ(), "AW_CH9_CRASH_HELPER=1", "AW_CH9_CRASH_ROOT="+root)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if e = command.Start(); e != nil {
		t.Fatal(e)
	}
	killed := false
	defer func() {
		if !killed {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	deadline := time.Now().Add(150 * time.Second)
	for {
		if _, e = os.Stat(filepath.Join(root, "ready")); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not reach committed peer boundary")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e = command.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = command.Wait()
	killed = true
	if e == nil {
		t.Fatal("child was not killed")
	}
	data, e := os.ReadFile(filepath.Join(root, "snapshot.json"))
	if e != nil {
		t.Fatal(e)
	}
	var snapshot peerCrashSnapshot
	if e = json.Unmarshal(data, &snapshot); e != nil {
		t.Fatal(e)
	}
	open := func(role core.NodeRole, instance core.InstanceID) *pairingHTTP {
		t.Helper()
		path := filepath.Join(root, string(instance), "data")
		store, e := sqlite.Open(context.Background(), sqlite.Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { store.Close(context.Background()) })
		cfg := config.Config{NodeRole: role, InstanceID: instance, DataDirectory: path, Environment: "test", DevelopmentMode: true, MinimumOwnerVersion: 1, InstanceLeaseLimits: secret.DefaultLeaseLimits(), WalletLeaseLimits: secret.DefaultLeaseLimits()}
		keys, e := NewKeyRuntime(store, instance, cfg)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { keys.Close(context.Background()) })
		return startPairingHTTP(t, store, &keyRuntimeFixtureConfig{cfg: cfg, keys: keys})
	}
	a, b := open(core.RoleLocal, "live-local"), open(core.RolePolicy, "live-policy")
	// Unlock leases are deliberately absent after restart, although the signed
	// records, encrypted TLS material and Owner operation intent are durable.
	if _, e = a.provider.PeerTLSIdentity(context.Background(), snapshot.Body.PairingID); e == nil {
		t.Fatal("lease survived process death")
	}
	get := func(h *pairingHTTP) model.SignedRecord {
		t.Helper()
		var r model.SignedRecord
		if e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			var e error
			r, e = tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.InstanceBinding, snapshot.Body.PairingID)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return r
	}
	if get(a).Body.State != "COMMITTING" || get(b).Body.State != "ACTIVE" {
		t.Fatal("durable half commit was discarded")
	}
	a.unsealOperation(t, "kill-recovery-a-unseal")
	b.unsealOperation(t, "kill-recovery-b-unseal")
	codec, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	server, e := peertls.Start(context.Background(), "127.0.0.1:0", b.provider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Close(ctx)
	})
	caller, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, a.provider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.provider.(interface{ InstallPeerCaller(peerport.Caller) error }).InstallPeerCaller(caller); e != nil {
		t.Fatal(e)
	}
	raw, _ := codec.EncodePeerCommand(snapshot.Body)
	code, out := a.call(t, a.client, "POST", "/v1/admin/peer-control", raw, snapshot.Proof, "")
	if code != 200 {
		t.Fatal("recovery failed", code, string(out))
	}
	var first base.InstancePeerBinding
	for _, h := range []*pairingHTTP{a, b} {
		r := get(h)
		var st struct{ Binding base.InstancePeerBinding }
		if r.Body.State != "ACTIVE" || json.Unmarshal(r.Body.Payload, &st) != nil {
			t.Fatal("pair did not converge")
		}
		if first.PairingID == "" {
			first = st.Binding
		} else if first != st.Binding {
			t.Fatal("two nodes committed different bindings")
		}
		if e = h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			rows, e := tx.Peering().List(tx.Context(), h.f.cfg.InstanceID, model.InstanceBinding, "", 100)
			if e == nil && (len(rows) != 1 || rows[0].Body.PairingID != snapshot.Body.PairingID) {
				t.Fatal("recovery created another pairing")
			}
			return e
		}); e != nil {
			t.Fatal(e)
		}
	}
}
