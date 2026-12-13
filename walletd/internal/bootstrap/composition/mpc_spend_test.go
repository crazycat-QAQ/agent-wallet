//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	transactionapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"sync/atomic"
)

type dropReceiptClient struct {
	*transport.SigningClient
	variantsOnly bool
	dropped      atomic.Bool
	dropClose    atomic.Bool
}

func (d *dropReceiptClient) Call(ctx context.Context, pair, profile string, q p.PeerRequest) (p.Result, error) {
	reply, err := d.SigningClient.Call(ctx, pair, profile, q)
	if err == nil && q.Body.Action == p.RecoverPayment && reply.State == "CLOSED" && d.dropClose.CompareAndSwap(true, false) {
		return p.Result{}, core.ErrAuthenticationUnavailable
	}
	return reply, err
}

func (d *dropReceiptClient) DialSigning(c context.Context, pair, remote, req string) (port.SigningChannel, error) {
	channel, e := d.SigningClient.DialSigning(c, pair, remote, req)
	if e != nil {
		return nil, e
	}
	if d.variantsOnly && !strings.HasPrefix(req, "variant-") {
		return channel, nil
	}
	return &dropReceiptChannel{channel, d}, nil
}

type dropReceiptChannel struct {
	port.SigningChannel
	d *dropReceiptClient
}

func (d *dropReceiptChannel) Reserve(c context.Context, q p.PeerRequest, proof []byte) (p.Result, error) {
	out, e := d.SigningChannel.Reserve(c, q, proof)
	if e == nil && d.d.dropped.CompareAndSwap(false, true) {
		return p.Result{}, core.ErrAuthenticationUnavailable
	}
	return out, e
}
func TestMPCSpendAdmissionAndQuota(t *testing.T) {
	c := storage.PeerAdmission(context.Background())
	as, af := namedNodeFixture(t, core.RoleLocal, "task-local")
	bs, bf := namedNodeFixture(t, core.RolePolicy, "task-policy")
	q := taskDeclaration(t, af, bf)
	f := &peerPairFixture{a: &pairingHTTP{f: af}, b: &pairingHTTP{f: bf}, pair: q.Pair.PairingID}
	raw, _, _ := mpcManifest(t, f, q.Wallet, 1, policy.ManifestHash{})
	mc, _ := canonical.NewPolicyManifestCodec()
	m, e := mc.DecodeSignedManifest(raw)
	if e != nil {
		t.Fatal(e)
	}
	fields := m.Manifest.Fields()
	fields.Agent.Scopes = []string{"address.derive", "transaction.cancel", "transaction.confirm", "transaction.prepare", "transaction.quota", "transaction.read", "transaction.wait", "wallet.read"}
	rule := &fields.Rules.EVM[0]
	rule.NativeValue.PerTransaction = apiAmount(t, "5")
	rule.NativeValue.PerWindow = apiAmount(t, "8")
	rule.AllowNativeTransfer = true
	rule.MaxOutstanding = 8
	gas, _ := evm.NewGasLimit(21000)
	fees := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "2"), MaxPriorityFeePerGas: apiAmount(t, "1")}
	rule.Fees = fees
	rule.GasBudget.PerWindow = apiAmount(t, "1000000")
	rule.GasBudget.PerTransaction = apiAmount(t, "42000")
	to, _ := evm.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	rule.Recipients = []evm.Address{to}
	rule.DeniedRecipients = nil
	header := types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), GasLimit: 30000000, Time: 100, BaseFee: big.NewInt(1)}
	data, _ := json.Marshal(header)
	var block map[string]any
	json.Unmarshal(data, &block)
	block["hash"] = header.Hash()
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage
			Method string
		}
		json.NewDecoder(r.Body).Decode(&req)
		var v any
		switch req.Method {
		case "eth_chainId":
			n, _ := new(big.Int).SetString(rule.Selection.Chain.Reference, 10)
			v = "0x" + n.Text(16)
		case "eth_getBlockByNumber":
			v = block
		case "eth_getTransactionCount", "eth_getBalance":
			v = "0x0"
		default:
			t.Errorf("unexpected RPC %s", req.Method)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": v})
	}))
	defer rpc.Close()
	af.cfg.EVMRPCProfiles = []evm.RPCSettings{{Selection: rule.Selection, Endpoint: rpc.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: evm.FinalityConfirmations, Confirmations: 2}}
	af.cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: fees, ERC20: fees, Contract: fees}, MaxOutstanding: 8}
	f.a = startPairingHTTP(t, as, af)
	f.b = startPairingHTTP(t, bs, bf)
	f.a.unseal(t)
	f.b.unseal(t)
	q = deliverProtected(t, f, q)
	a, b := nodesFor(f)
	if e = creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	pc, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	bh, e := newWalletTaskTransport(bs, f.b.provider.(taskHost), bf.cfg, b)
	if e != nil {
		t.Fatal(e)
	}
	server, e := peertls.StartWithMPC(c, "127.0.0.1:0", f.b.provider, pc, id, bh)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(c)
	client, e := transport.NewSigningClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	dialer := &dropReceiptClient{SigningClient: client}
	if e = f.a.localNode.management.InstallPeerCaller(dialer); e != nil {
		t.Fatal(e)
	}
	raw, pop, _ := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
	if code, _, out := installMPCPolicy(t, f, f.pair, q.Wallet, 1, raw, pop, "policy-for-spend"); code != 200 {
		t.Fatal(code, string(out))
	}
	if e = f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}
	cap, _, _ := storedCandidate(t, f.a, q)
	unlock := func(h *pairingHTTP, op string) {
		cmd, proof := makeUnlock(t, h, q, cap.ConfigID, 120, op, testWalletPassword(h))
		w, _ := pc.EncodePeerCommand(cmd)
		if code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", w, proof, ""); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	unlock(f.a, "unlock-A")
	if e = bf.keys.WalletLocker().Lock(c, core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}); e != nil {
		t.Fatal(e)
	}
	ref := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	mf := &managementFixture{cfg: af, id: id}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
	defer clear(key)
	proof := func(action identity.APIAction, op string, hash identity.MessageDigest) []byte {
		v := mf.agentProof(t, action, op, ref, hash)
		v.Message.AgentID = fields.Agent.AgentID
		if op == "first-confirm" {
			v.Message.Replay.Expiry = identity.MessageTime(time.Now().Add(3 * time.Second).UnixMilli())
		}
		h, _ := id.HashAgentRequest(v.Message)
		v.Signature = identity.MessageSignature(ed25519.Sign(key, h[:]))
		p, _ := id.EncodeSignedAgentRequest(v)
		return p
	}
	post := func(path string, body, proof []byte) []byte {
		payload, _ := json.Marshal(map[string][]byte{"body": body, "proof": proof})
		code, out := f.a.send(t, f.a.agent, "POST", path, payload, nil, nil)
		if code != 200 {
			t.Fatalf("%s %d %s", path, code, out)
		}
		return out
	}
	read := func(op string, want string, version core.StateVersion) {
		qc, _ := canonical.NewQueryCodec()
		body := evm.QueryBody{Action: identity.ActionTransactionQuota, Wallet: ref, Environment: q.Pair.Environment, OperationID: core.OperationID(op)}
		raw, _ := qc.EncodeQuery(body)
		hash, _ := qc.HashQuery(body)
		code, out := f.a.send(t, f.a.agent, "GET", "/v1/quota", nil, raw, proof(body.Action, op, hash))
		var result evm.QueryResult
		if want == "offline" {
			if code == 200 {
				t.Fatal("offline quota", string(out))
			}
			return
		}
		if code != 200 || json.Unmarshal(out, &result) != nil || result.Quota == nil || result.Quota.LedgerVersion != version || result.Quota.Chains[0].Native != apiAmount(t, want) {
			t.Fatalf("quota %s: %d %s", op, code, out)
		}
	}
	read("before", "8", 0)
	dc, _ := canonical.NewAddressDerivationCodec()
	db := address.DeriveBody{Environment: q.Pair.Environment, Wallet: ref, Selection: rule.Selection, OperationID: "derive-spend"}
	draw, _ := dc.EncodeDerivation(db)
	dh, _ := dc.HashDerivation(db)
	var derived address.DeriveResult
	if e = json.Unmarshal(post("/v1/wallets/W1/addresses:derive", draw, proof(identity.ActionAddressDerive, "derive-spend", dh)), &derived); e != nil {
		t.Fatal(e)
	}
	var expired evm.ConfirmationRecord
	prepare := func(op string) (string, []byte, []byte) {
		scope := evm.IntentScope{Selection: rule.Selection, From: address.Ref{Wallet: ref, AddressID: derived.AddressID}}
		native, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: scope, To: to, Amount: apiAmount(t, "5"), Fees: fees})
		if e != nil {
			t.Fatal(e)
		}
		intent, _ := evm.NativeIntent(native)
		ic, _ := canonical.NewEVMIntentCodec()
		wire, _ := ic.EncodeIntent(intent)
		digest, _ := ic.HashIntent(intent)
		if op == "short-plan" {
			n := f.a.localNode
			s, e := newMPCEVMPreparerWithRPC(as, ref.InstanceID, n.evm[rule.Selection].reader, af.cfg.EVMPreparation.Fees, 8, n.pairings.MPCTransactionAgent, 4*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			signed, e := id.DecodeSignedAgentRequest(proof(identity.ActionTransactionPrepare, op, digest))
			if e != nil {
				t.Fatal(e)
			}
			rec, e := s.Prepare(c, transactionapp.PrepareRequest{Intent: intent, Proof: signed})
			if e != nil {
				t.Fatal("short plan", e)
			}
			cc, _ := canonical.NewEVMConfirmationCodec()
			conf := evm.ConfirmBody{Ref: rec.Job.Ref, Plan: rec.Plan, NonceGeneration: rec.NonceGeneration, JobVersion: rec.Job.Version, ValidUntil: rec.ValidUntil}
			raw, _ := cc.EncodeConfirmation(conf)
			hash, _ := cc.HashConfirmation(conf)
			return "/v1/transactions/" + rec.Job.Ref.RequestID + ":confirm", raw, proof(identity.ActionTransactionConfirm, op+"-confirm", hash)
		}
		if op == "locked" {
			packet, _ := json.Marshal(map[string][]byte{"body": wire, "proof": proof(identity.ActionTransactionPrepare, op, digest)})
			code, raw := f.a.send(t, f.a.agent, "POST", "/v1/transactions:prepare", packet, nil, nil)
			if code != 423 || !strings.Contains(string(raw), "POLICY_WALLET_LOCKED") {
				t.Fatal("prepare before unlock", code, string(raw))
			}
			return "", nil, nil
		}
		var result evm.PrepareResult
		if e = json.Unmarshal(post("/v1/transactions:prepare", wire, proof(identity.ActionTransactionPrepare, op, digest)), &result); e != nil {
			t.Fatal(e)
		}
		cc, _ := canonical.NewEVMConfirmationCodec()
		conf, e := cc.DecodeConfirmation(result.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		digest, _ = cc.HashConfirmation(conf)
		return "/v1/transactions/" + result.RequestID + ":confirm", result.ConfirmationBody, proof(identity.ActionTransactionConfirm, op+"-confirm", digest)
	}
	wallets, e := f.a.localNode.management.DiscoverLeases(c, fields.Agent.Key.PublicKey)
	if e != nil || len(wallets) != 1 || wallets[0].Leases == nil || wallets[0].Leases.Local.Wallet != "UNLOCKED" || wallets[0].Leases.Policy.Wallet != "LOCKED" {
		t.Fatal("wallet show", wallets, e)
	}
	prepare("locked")
	unlock(f.b, "unlock-B-for-prepare")
	path, body, sig := prepare("first")
	if e = bf.keys.WalletLocker().Lock(c, core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}); e != nil {
		t.Fatal(e)
	}
	locked := post(path, body, sig)
	if !strings.Contains(string(locked), "WALLET_LOCKED") || dialer.dropped.Load() {
		t.Fatalf("locked policy: %s", locked)
	}
	read("after-locked", "8", 0)

	cc, _ := canonical.NewEVMConfirmationCodec()
	cb, _ := cc.DecodeConfirmation(body)
	verifyWait := func(op, want string) {
		qb := evm.QueryBody{Environment: q.Pair.Environment, Wallet: ref, RequestID: cb.Ref.RequestID, Action: identity.ActionTransactionWait, OperationID: core.OperationID(op), TimeoutSeconds: 2}
		qc, _ := canonical.NewQueryCodec()
		raw, _ := qc.EncodeQuery(qb)
		hash, _ := qc.HashQuery(qb)
		code, raw := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+cb.Ref.RequestID+"/wait", nil, raw, proof(qb.Action, op, hash))
		var r evm.QueryResult
		if code != 200 || json.Unmarshal(raw, &r) != nil || r.Transaction == nil || r.Transaction.NextAction != want {
			t.Fatal("blocked request", code, string(raw))
		}
	}
	verifyWait("B-locked", "owner_unlock_policy_wallet")
	unlock(f.b, "unlock-B-again")
	old, _ := id.DecodeSignedAgentRequest(sig)
	time.Sleep(time.Until(time.UnixMilli(int64(old.Message.Replay.Expiry))))
	verifyWait("expired-confirm", "confirm_original_plan")
	hash, _ := cc.HashConfirmation(cb)
	sig = proof(identity.ActionTransactionConfirm, "renew-first", hash)
	first := post(path, body, sig)
	if !dialer.dropped.Load() || !strings.Contains(string(first), `"authorization_status":"UNKNOWN"`) {
		t.Fatalf("B never reserved: %s", first)
	}
	read("after-drop", "3", 1)
	result := post(path, body, sig)
	if !strings.Contains(string(result), `"authorization_status":"RESERVED"`) {
		t.Fatalf("retry: %s", result)
	}
	replay := post(path, body, sig)
	if !bytes.Equal(result, replay) {
		t.Fatalf("different receipt %s %s", result, replay)
	}
	path, body, sig = prepare("second")
	denied := post(path, body, sig)
	if !strings.Contains(string(denied), "QUOTA_INSUFFICIENT") {
		t.Fatalf("over quota: %s", denied)
	}
	read("after-denial", "3", 1)
	// A plan that expired before B reserved is closed under its original request.
	path, body, sig = prepare("short-plan")
	short, _ := cc.DecodeConfirmation(body)
	policyRef := core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: ref.WalletID}
	if e = bf.keys.WalletLocker().Lock(c, policyRef); e != nil {
		t.Fatal(e)
	}
	if locked := post(path, body, sig); !strings.Contains(string(locked), "WALLET_LOCKED") {
		t.Fatal("short confirm", string(locked))
	}
	if e = as.WithinTransaction(c, func(tx storage.TxPorts) error {
		var err error
		expired, err = tx.Transactions().GetConfirmation(tx.Context(), short.Ref)
		return err
	}); e != nil {
		t.Fatal(e)
	}
	time.Sleep(time.Until(short.ValidUntil))
	abort := evm.AbortBody{Ref: short.Ref, PlanHash: expired.Job.Plan.Hash, Generation: short.NonceGeneration, JobVersion: expired.Job.Version, Reason: evm.AbortCancel}
	ac, _ := canonical.NewEVMAbortCodec()
	aw, _ := ac.EncodeAbort(abort)
	ah, _ := ac.HashAbort(abort)
	cancelProof := proof(identity.ActionTransactionCancel, "close-short", ah)
	dialer.dropClose.Store(true)
	cancelPath := "/v1/transactions/" + short.Ref.RequestID + ":cancel"
	packet, _ := json.Marshal(map[string][]byte{"body": aw, "proof": cancelProof})
	if code, _ := f.a.send(t, f.a.agent, "POST", cancelPath, packet, nil, nil); code == 200 || dialer.dropClose.Load() {
		t.Fatal("lost termination receipt released the nonce")
	}
	if e = as.WithinTransaction(c, func(tx storage.TxPorts) error {
		_, err := tx.Transactions().GetAbort(tx.Context(), short.Ref)
		if !errors.Is(err, core.ErrNotFound) {
			return core.ErrInvalidTransition
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	post("/v1/transactions/"+short.Ref.RequestID+":cancel", aw, cancelProof)
	if e = as.WithinTransaction(c, func(tx storage.TxPorts) error {
		_, e := tx.Transactions().GetAbort(tx.Context(), short.Ref)
		return e
	}); e != nil {
		t.Fatal("nonce was not released", e)
	}
	if e = bs.WithinTransaction(c, func(tx storage.TxPorts) error {
		r, e := tx.Peering().Get(tx.Context(), bf.cfg.InstanceID, p.PaymentRecovery, p.PaymentRecoveryID(ref, short.Ref.RequestID))
		if e != nil || r.Body.State != "CLOSED" {
			return core.ErrInvalidTransition
		}
		_, e = tx.Peering().Get(tx.Context(), bf.cfg.InstanceID, p.SpendAuthorization, short.Ref.RequestID)
		if !errors.Is(e, core.ErrNotFound) {
			return core.ErrInvalidTransition
		}
		return nil
	}); e != nil {
		t.Fatal("B close missing", e)
	}
	unlock(f.b, "unlock-after-expiry")
	_, afterWire, _ := prepare("after-expiry")
	after, e := cc.DecodeConfirmation(afterWire)
	if e != nil || after.Plan.Parameters().Nonce != short.Plan.Parameters().Nonce || after.NonceGeneration <= short.NonceGeneration {
		t.Fatal("closed nonce was not reusable", e)
	}
	server.Close(c)
	view := f.a.localNode.management.TaskParticipant()
	side, _ := view.PeerWalletLease(c, ref, "")
	if side.Wallet != "UNKNOWN" {
		t.Fatal("offline B", side)
	}
	read("offline", "offline", 0)
}
