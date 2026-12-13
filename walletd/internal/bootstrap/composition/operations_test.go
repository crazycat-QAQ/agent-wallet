//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	mg "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestW1PeerOfflineLeavesSameNodeW2Signing(t *testing.T) { runMPCSign(t, true, "ops-isolation") }

// Both profiles are approved on B. The fixture switches which chain returns
// its expected ID while leaving A's Ethereum endpoint available throughout.
func policyReadinessProfiles(t *testing.T, ethereum evm.RPCSettings) ([]evm.RPCSettings, func(bool)) {
	t.Helper()
	var otherChain atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage
			Method string
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil || call.Method != "eth_chainId" {
			http.Error(w, "unexpected RPC", 400)
			return
		}
		chainID := "0x1"
		if otherChain.Load() {
			chainID = "0xa"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": call.ID, "jsonrpc": "2.0", "result": chainID})
	}))
	t.Cleanup(server.Close)
	ethereum.Endpoint = server.URL
	other := ethereum
	other.Selection.Chain.Reference = "10"
	return []evm.RPCSettings{ethereum, other}, otherChain.Store
}
func exerciseWalletIsolation(t *testing.T, f *peerPairFixture, w1 core.WalletRef, swapPolicyChain func(bool), disconnect, confirmOffline func()) {
	t.Helper()
	c := context.Background()
	h := f.a
	mc, _ := cc.NewManagementCodec()
	id, _ := cc.New()
	// W2 has its own Agent key while W1 remains bound to its offline MPC policy.
	mf := &managementFixture{agentSeed: 45, n: h.localNode, s: h.s.(*sqlite.Store), cfg: h.f, c: mc, id: id, owner: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32)), password: managementTestSecret(t, "W2-test-password"), recovery: managementTestSecret(t, string(bytes.Repeat([]byte{89}, 32)))}
	read := func(host *pairingHTTP, ref core.WalletRef, op, want string) {
		t.Helper()
		owner := &managementFixture{s: host.s.(*sqlite.Store), cfg: host.f, c: mc, id: id, owner: mf.owner}
		b := mg.Body{Action: "wallet.readiness", Wallet: ref.WalletID, Instance: ref.InstanceID, Operation: core.OperationID(op), Environment: h.f.cfg.Environment}
		raw, e := mc.EncodeManagement(b)
		if e != nil {
			t.Fatal(e)
		}
		code, out := host.call(t, host.client, "POST", "/v1/admin/wallets/"+string(ref.WalletID)+":readiness", raw, owner.request(t, b).Proof, "")
		var result mg.Result
		if code != 200 || json.Unmarshal(out, &result) != nil || result.State != want {
			t.Fatal(op, code, string(out))
		}
	}
	policyRef := core.WalletRef{InstanceID: f.b.f.cfg.InstanceID, WalletID: w1.WalletID}
	if code, _ := f.b.send(t, f.b.client, "GET", "/ready", nil, nil, nil); code != 503 {
		t.Fatal("B instance should report the other broken RPC", code)
	}
	read(f.b, policyRef, "unrelated-chain-offline", "READY")
	read(h, w1, "before-disconnect", "READY")
	swapPolicyChain(true)
	read(f.b, policyRef, "only-unrelated-chain-up", "RPC_UNAVAILABLE")
	read(h, w1, "missing-ethereum", "PEER_NOT_READY")
	swapPolicyChain(false)
	disconnect()
	read(h, w1, "after-disconnect", "PEER_UNAVAILABLE")
	confirmOffline()
	code, out := h.send(t, h.client, "GET", "/ready", nil, nil, nil)
	if code != 200 {
		t.Fatal("A unavailable", code, string(out))
	}
	active := mf.active(t)
	mf.unlock(t, active.Wallet)
	w2 := core.WalletRef{InstanceID: w1.InstanceID, WalletID: active.Wallet.WalletID}
	read(h, w2, "local-independent", "READY")
	sel := h.f.cfg.EVMRPCProfiles[0].Selection
	dc, _ := cc.NewAddressDerivationCodec()
	b := address.DeriveBody{Environment: h.f.cfg.Environment, Wallet: w2, Selection: sel, OperationID: "w2-address"}
	hash, _ := dc.HashDerivation(b)
	derived, e := mf.n.management.Derive(c, b, mf.agentProof(t, identity.ActionAddressDerive, string(b.OperationID), w2, hash))
	if e != nil {
		t.Fatal(e)
	}
	to, _ := evm.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	native, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: evm.IntentScope{Selection: sel, From: address.Ref{Wallet: w2, AddressID: derived.AddressID}}, To: to, Amount: apiAmount(t, "1"), Fees: h.f.cfg.EVMPreparation.Fees.Native})
	if e != nil {
		t.Fatal(e)
	}
	intent, _ := evm.NativeIntent(native)
	ic, _ := cc.NewEVMIntentCodec()
	ih, _ := ic.HashIntent(intent)
	prepared, e := mf.n.management.Prepare(c, intent, mf.agentProof(t, identity.ActionTransactionPrepare, "w2-prepare", w2, ih))
	if e != nil {
		t.Fatal(e)
	}
	codec, _ := cc.NewEVMConfirmationCodec()
	body, e := codec.DecodeConfirmation(prepared.ConfirmationBody)
	if e != nil {
		t.Fatal(e)
	}
	ch, _ := codec.HashConfirmation(body)
	proof, e := id.EncodeSignedAgentRequest(mf.agentProof(t, identity.ActionTransactionConfirm, "w2-confirm", w2, ch))
	if e != nil {
		t.Fatal(e)
	}
	packet, e := json.Marshal(map[string][]byte{"body": prepared.ConfirmationBody, "proof": proof})
	if e != nil {
		t.Fatal(e)
	}
	code, out = h.send(t, h.agent, "POST", "/v1/transactions/"+prepared.RequestID+":confirm", packet, nil, nil)
	var signed struct{ State string }
	if code != 200 || json.Unmarshal(out, &signed) != nil || signed.State != "SIGNED" {
		t.Fatal("W2 signing", code, string(out))
	}
}

func assertW1Telemetry(t *testing.T, f *peerPairFixture, request, logs string, body, proof []byte) {
	t.Helper()
	h := sha256.Sum256([]byte("walletd/request-trace/v1\x00" + request))
	trace := hex.EncodeToString(h[:16])
	stages := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var row struct{ Stage, Outcome, Trace string }
		if json.Unmarshal([]byte(line), &row) != nil {
			t.Fatal("unstructured operation log")
		}
		if row.Trace == trace {
			stages[row.Stage+"/"+row.Outcome]++
		}
	}
	if stages["confirm/started"] < 3 || stages["confirm/limited"] < 1 || stages["peer_reserve/started"] != 1 || stages["final_gate/ok"] != 1 {
		t.Fatal("incorrect correlated trace", stages)
	}
	resp, e := f.a.client.Get("http://unix/metrics")
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	metrics, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal(e)
	}
	code := resp.StatusCode
	if code != 200 || !strings.Contains(string(metrics), `walletd_resource_limited_total{resource="wallet"} 1`) {
		t.Fatal("missing metric", code)
	}
	if code, _ := f.a.send(t, f.a.agent, "GET", "/metrics", nil, nil, nil); code == 200 {
		t.Fatal("agent accessed metrics")
	}
	for _, secret := range []string{request, base64.StdEncoding.EncodeToString(proof), base64.StdEncoding.EncodeToString(body), "CANARY", "test wallet", "0x1111111111111111111111111111111111111111"} {
		if strings.Contains(logs, secret) || strings.Contains(string(metrics), secret) {
			t.Fatal("sensitive value escaped")
		}
	}
	if strings.Contains(string(metrics), trace) {
		t.Fatal("high cardinality metric")
	}
}
