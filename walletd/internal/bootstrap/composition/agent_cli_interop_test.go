//go:build agentcli && (linux || darwin)

package composition

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Opt-in integration with the compiled client. Only public, deterministic fixture keys.
func TestAgentCLIOnLocalSocket(t *testing.T) {
	f := newManagementFixture(t)
	ready, pkg := f.ready(t, f.stage(t, "creation-one"))
	q := f.activation(t, ready, pkg)
	root, err := os.MkdirTemp("/tmp", "w1-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg.cfg
	cfg.DevelopmentMode = true
	cfg.ListenAddress = filepath.Join(root, "run", "agent.sock")
	dataHome := root
	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("node", append([]string{"../../../../cli/tests/integration/agent_signed.mjs", cfg.Environment, string(cfg.InstanceID), string(ready.Wallet.WalletID), cfg.ListenAddress}, args...)...)
		cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dataHome)
		out, e := cmd.Output()
		if e != nil {
			t.Fatalf("Agent %s: %v %s", args[0], e, e.(*exec.ExitError).Stderr)
		}
		return out
	}
	pc, _ := canonicalcbor.NewPolicyManifestCodec()
	raw, err := pc.EncodeManifest(q.Signed.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	r := q.Possession.Message.Replay
	// The Owner command already commits to the expected proof hash.
	proof := run("prove", base64.StdEncoding.EncodeToString(raw), strconv.FormatUint(uint64(r.IssuedAt), 10), strconv.FormatUint(uint64(r.Expiry), 10))
	q.Possession, err = f.id.DecodeSignedAgentRequest(proof)
	if err != nil {
		t.Fatal(err)
	}
	active, err := f.n.management.ActivateInitial(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	f.unlock(t, active.Wallet)
	server, err := NewLocalAPI(context.Background(), f.n, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())
	run("discovery-cli")
	first := run("read")
	if again := run("resume"); string(first) != string(again) {
		t.Fatal("lost original operation after restart")
	}
	var original struct {
		address.DeriveResult
		Expires int64
	}
	if err = json.Unmarshal(run("derive-drop"), &original); err != nil || original.Index != 0 || original.AddressID == "" {
		t.Fatal("missing first allocation", err)
	}
	// Keep the pending, unacknowledged journal for a second restart after revocation.
	stale := t.TempDir()
	dir := filepath.Join(stale, "agent-wallet")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := "requests.sqlite"
	data, err := os.ReadFile(filepath.Join(root, "agent-wallet", name))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(time.UnixMilli(original.Expires)))
	var recovered address.DeriveResult
	result := run("derive-resume")
	if err = json.Unmarshal(result, &recovered); err != nil || recovered.OperationID != original.OperationID ||
		recovered.AddressID != original.AddressID || recovered.Address != original.Address || recovered.WalletID != original.WalletID {
		t.Fatal("did not recover the original address", err)
	}
	if again := run("derive-resume"); string(again) != string(result) {
		t.Fatal("renewed proof changed result after restart")
	}
	run("rejections")
	ref := q.Signed.Manifest.Fields().Scope.Wallet
	if err = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		records, e := tx.Addresses().List(tx.Context(), ref, storemodel.PageRequest{Limit: 10})
		if e != nil {
			return e
		}
		if len(records) != 1 || records[0].PublicResult() != original.DeriveResult {
			t.Fatal("unexpected allocation history")
		}
		cursor, e := tx.Addresses().Cursor(tx.Context(), records[0].Scope)
		if e == nil && cursor.Next != 1 {
			t.Fatalf("address cursor advanced to %d", cursor.Next)
		}
		return e
	}); err != nil {
		t.Fatal(err)
	}
	// This separate operation was journaled but never reached A before its proof expired.
	var unsent address.DeriveResult
	if err = json.Unmarshal(run("derive-unsent"), &unsent); err != nil || unsent.WalletID != ref.WalletID ||
		unsent.AddressID == "" || unsent.AddressID == original.AddressID {
		t.Fatal("did not complete previously unsent derivation", err)
	}
	fields := f.nextPolicy(t, ref)
	fields.Agent.Status = identity.CredentialRevoked
	if _, err = f.n.management.WritePolicy(context.Background(), f.policyRequest(t, fields, "revoke-after-derive", 0), identity.ActionAgentRevoke); err != nil {
		t.Fatal(err)
	}
	dataHome = stale
	run("derive-revoked")
}
