//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	transactionapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func apiAmount(t *testing.T, s string) evm.Uint256 {
	t.Helper()
	n, e := evm.ParseUint256(s)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func TestVariantGateUnknownNeverResigns(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-gate-unknown")
}
func TestVariantSaveFailureNeverResigns(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-save-fail")
}
func TestVariantSaveCommitUnknownRecovers(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-save-unknown")
}
func TestAgentCancelConfirmRace(t *testing.T)     { agentTransactionHTTP(t, true, "variant-race-cancel") }
func TestAgentPreSignCancelAndReuse(t *testing.T) { agentTransactionHTTP(t, true, "variant-reuse") }
func TestAgentFillHoleWithGrant(t *testing.T)     { agentTransactionHTTP(t, true, "variant-fill-agent") }
func TestOwnerFillHoleAfterAgentRevoked(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-fill-owner")
}
func TestAgentSpeedupWinnerOriginal(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-speedup-original")
}
func TestAgentSpeedupWinnerVariant(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-speedup-new")
}
func TestOwnerCancelWithRevokedAgent(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-owner-cancel")
}
func TestOwnerRepairReservationFailureResponse(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-owner-reserve-fail")
}
func TestOwnerRepairReservationUnknownResponse(t *testing.T) {
	agentTransactionHTTP(t, true, "variant-owner-reserve-unknown")
}
func TestAgentReconcileTokenSuccess(t *testing.T) {
	agentTransactionHTTP(t, true, "chain-token-success")
}
func TestAgentReconcileTokenRevert(t *testing.T) { agentTransactionHTTP(t, true, "chain-token-revert") }
func TestAgentReconcileContractSuccess(t *testing.T) {
	agentTransactionHTTP(t, true, "chain-contract-success")
}
func TestAgentReconcileContractRevert(t *testing.T) {
	agentTransactionHTTP(t, true, "chain-contract-revert")
}
func TestAgentReconcileFinalizedSuccess(t *testing.T) { agentTransactionHTTP(t, true, "chain-success") }
func TestAgentReconcileFinalizedRevert(t *testing.T)  { agentTransactionHTTP(t, true, "chain-revert") }
func TestAgentBroadcastReportsNeverReleaseRisk(t *testing.T) {
	agentTransactionHTTP(t, true, "reports")
}
func TestLocalHDQuotaRequiresScope(t *testing.T) {
	agentTransactionHTTP(t, false, "quota-without-scope")
}
func TestAgentQueriesWaitEventsAndRecovery(t *testing.T) { agentTransactionHTTP(t, true, "queries") }
func TestAgentTransactionHTTPPrepareConfirmAndAuthorize(t *testing.T) {
	agentTransactionHTTP(t, false, "")
}
func TestAgentTransactionRealSigningAndCiphertext(t *testing.T) { agentTransactionHTTP(t, true, "") }
func TestAgentSigningSaveFailureNeverResigns(t *testing.T) {
	agentTransactionHTTP(t, true, "save-fail")
}
func TestAgentSigningGateUnknownNeverSigns(t *testing.T) {
	agentTransactionHTTP(t, true, "gate-unknown")
}
func TestAgentSigningSaveCommitUnknownRecovers(t *testing.T) {
	agentTransactionHTTP(t, true, "save-unknown")
}
func agentTransactionHTTP(t *testing.T, enableSigning bool, fault string) {
	f := newManagementFixture(t)
	// A cancelled HTTP wait may still be unwinding its native read transaction.
	// Retry only the store's proven pre-callback contention, never unknown commits.
	fixtureTransaction := func(fn func(storage.TxPorts) error) error {
		until := time.Now().Add(3 * time.Second)
		for {
			e := f.s.WithinTransaction(context.Background(), fn)
			if !errors.Is(e, core.ErrTransactionInUse) || time.Now().After(until) {
				return e
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	selection := chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}
	header := &types.Header{Number: big.NewInt(42), Difficulty: big.NewInt(0), GasLimit: 30000000, Time: uint64(time.Now().Unix()), BaseFee: big.NewInt(1)}
	encoded, _ := json.Marshal(header)
	var block map[string]any
	if e := json.Unmarshal(encoded, &block); e != nil {
		t.Fatal(e)
	}
	block["hash"] = header.Hash()
	chainSimulation := &apiChain{header: header, revert: strings.HasSuffix(fault, "revert")}
	var calls, writes atomic.Int64
	var wrongChain atomic.Bool
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if e := json.NewDecoder(r.Body).Decode(&q); e != nil {
			w.WriteHeader(400)
			return
		}
		var result any
		if q.Method == "eth_sendRawTransaction" && r.Header.Get("X-Test-Client") == "true" {
			var encoded string
			if len(q.Params) != 1 || json.Unmarshal(q.Params[0], &encoded) != nil {
				w.WriteHeader(400)
				return
			}
			raw, e := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
			if e != nil || chainSimulation.submit(raw) != nil {
				w.WriteHeader(400)
				return
			}
			var tx types.Transaction
			_ = tx.UnmarshalBinary(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": tx.Hash().Hex()})
			return
		}
		calls.Add(1)
		if strings.HasPrefix(fault, "chain-") || strings.HasPrefix(fault, "variant-") {
			if result, handled := chainSimulation.reply(q.Method, q.Params); handled {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
				return
			}
		}
		switch q.Method {
		case "eth_chainId":
			result = "0x1"
			if wrongChain.Load() {
				result = "0x2"
			}
		case "eth_getBlockByNumber":
			result = block
		case "eth_getTransactionCount":
			result = "0x7"
			if len(q.Params) == 2 && string(q.Params[1]) == `"pending"` {
				result = "0x9"
			}
		case "eth_getBalance":
			result = "0x56bc75e2d63100000"
		default:
			writes.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "unexpected"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}))
	defer rpc.Close()
	f.n.Close()
	cfg := f.cfg.cfg
	cfg.EVMRPCProfiles = []evm.RPCSettings{{Selection: selection, Endpoint: rpc.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: evm.FinalityConfirmations, Confirmations: 2}}
	fees := func(g uint64) evm.EIP1559FeeBounds {
		gas, _ := evm.NewGasLimit(g)
		return evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "20"), MaxPriorityFeePerGas: apiAmount(t, "2")}
	}
	cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: fees(21000), ERC20: fees(80000), Contract: fees(90000)}, MaxOutstanding: 8}
	node, e := NewLocalNode(context.Background(), f.s, f.cfg.keys, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(node.Close)
	faultStore := &signingFaultStore{base: f.s, mode: fault}
	if !enableSigning {
		node.management, e = newLocalManagement(f.s, node, cfg, false)
		if e != nil {
			t.Fatal(e)
		}
	}
	if enableSigning {
		node.quota, e = newQuotaService(faultStore, f.cfg.keys, evm.RegisteredNetworks(cfg.EVMRPCProfiles))
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasPrefix(fault, "variant-") {
			node.evm[selection].replace, e = newEVMReplacements(faultStore, f.cfg.keys, cfg.InstanceID, node.evm[selection].reader, node.pairings, evm.RegisteredNetworks(cfg.EVMRPCProfiles))
			if e != nil {
				t.Fatal(e)
			}
		}
		node.management, e = newLocalManagement(faultStore, node, cfg, true)
		if e != nil {
			t.Fatal(e)
		}
	}
	f.n = node
	b := f.body(identity.ActionInstanceUnseal, "transaction-api-unseal", nil)
	b.InputID = "transaction-api-input-000000000001"
	if _, e = node.management.Unseal(context.Background(), f.request(t, b), model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
		t.Fatal(e)
	}
	active := f.active(t)
	f.unlock(t, active.Wallet)
	ref := core.WalletRef{InstanceID: cfg.InstanceID, WalletID: active.Wallet.WalletID}
	dc, _ := canonical.NewAddressDerivationCodec()
	db := address.DeriveBody{Environment: cfg.Environment, Wallet: ref, Selection: selection, OperationID: "transaction-address"}
	dh, _ := dc.HashDerivation(db)
	derived, e := node.management.Derive(context.Background(), db, f.agentProof(t, identity.ActionAddressDerive, string(db.OperationID), ref, dh))
	if e != nil {
		t.Fatal(e)
	}
	ic, _ := canonical.NewEVMIntentCodec()
	cc, _ := canonical.NewEVMConfirmationCodec()
	plans, _ := canonical.NewEVMPlanCodec()
	qc, _ := canonical.NewAuthorizationCodec()
	socketRoot, e := os.MkdirTemp("/tmp", "aw-transactions-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(socketRoot)
	socketRoot, e = filepath.EvalSymlinks(socketRoot)
	if e != nil {
		t.Fatal(e)
	}
	cfg.DevelopmentMode = true
	cfg.ListenAddress = filepath.Join(socketRoot, "run", "agent.sock")
	server, e := NewLocalAPI(context.Background(), node, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(context.Background())
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", cfg.ListenAddress)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	call := func(path string, body []byte, p identity.SignedAgentRequest) *httptest.ResponseRecorder {
		t.Helper()
		proof, e := f.id.EncodeSignedAgentRequest(p)
		if e != nil {
			t.Fatal(e)
		}
		payload, _ := json.Marshal(struct {
			Body  []byte `json:"body"`
			Proof []byte `json:"proof"`
		}{body, proof})
		r, e := http.NewRequest("POST", "http://unix"+path, bytes.NewReader(payload))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		w := httptest.NewRecorder()
		w.Code = response.StatusCode
		if _, e = io.Copy(w.Body, response.Body); e != nil {
			t.Fatal(e)
		}
		return w
	}
	reads, _ := canonical.NewPayloadReadCodec()
	readProofs := map[evm.PayloadReadBody]identity.SignedAgentRequest{}
	getPayload := func(b evm.PayloadReadBody) (*http.Response, map[string]string) {
		t.Helper()
		hash, e := reads.HashPayloadRead(b)
		if e != nil {
			t.Fatal(e)
		}
		p, ok := readProofs[b]
		if !ok {
			p = f.agentProof(t, identity.ActionTransactionSignedPayload, string(b.OperationID), b.Ref.Wallet, hash)
			readProofs[b] = p
		}
		body, _ := reads.EncodePayloadRead(b)
		proof, _ := f.id.EncodeSignedAgentRequest(p)
		request, e := http.NewRequest("GET", "http://unix/v1/transactions/"+b.Ref.RequestID+"/signed-payload", nil)
		if e != nil {
			t.Fatal(e)
		}
		request.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
		request.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(proof))
		response, e := client.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		var result map[string]string
		payload, e := io.ReadAll(response.Body)
		if e != nil {
			t.Fatal(e)
		}
		if response.StatusCode == 200 {
			if e = json.Unmarshal(payload, &result); e != nil {
				t.Fatal(e)
			}
		}
		return response, result
	}

	queryCodec, _ := canonical.NewQueryCodec()
	query := func(ctx context.Context, b evm.QueryBody) (evm.QueryResult, int, error) {
		hash, e := queryCodec.HashQuery(b)
		if e != nil {
			return evm.QueryResult{}, 0, e
		}
		p := f.agentProof(t, b.Action, string(b.OperationID), b.Wallet, hash)
		body, _ := queryCodec.EncodeQuery(b)
		proof, _ := f.id.EncodeSignedAgentRequest(p)
		path := "/v1/transactions"
		if b.Action == identity.ActionTransactionQuota {
			path = "/v1/quota"
		} else if b.Action == identity.ActionEventsRead {
			path = "/v1/events"
		} else if b.RequestID != "" {
			path += "/" + b.RequestID
			if b.Action == identity.ActionTransactionWait {
				path += "/wait"
			}
		}
		r, e := http.NewRequestWithContext(ctx, "GET", "http://unix"+path, nil)
		if e != nil {
			return evm.QueryResult{}, 0, e
		}
		r.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
		r.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(proof))
		response, e := client.Do(r)
		if e != nil {
			return evm.QueryResult{}, 0, e
		}
		defer response.Body.Close()
		var out evm.QueryResult
		if response.StatusCode == 200 {
			e = json.NewDecoder(response.Body).Decode(&out)
		}
		return out, response.StatusCode, e
	}
	if fault == "quota-without-scope" {
		b := evm.QueryBody{Action: identity.ActionTransactionQuota, Environment: cfg.Environment, Wallet: ref, OperationID: "quota-without-scope"}
		_, status, err := query(context.Background(), b)
		if err != nil || status != http.StatusForbidden {
			t.Fatalf("query without transaction.quota: status=%d err=%v", status, err)
		}
		return
	}
	var retained evm.PayloadReadBody
	var retainedRaw string
	scope := evm.IntentScope{Selection: selection, From: address.Ref{Wallet: ref, AddressID: derived.AddressID}}
	recipient, _ := evm.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	native := func(to evm.Address) evm.TransactionIntent {
		v, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: scope, To: to, Amount: apiAmount(t, "1"), Fees: fees(100000)})
		if e != nil {
			t.Fatal(e)
		}
		i, e := evm.NativeIntent(v)
		if e != nil {
			t.Fatal(e)
		}
		return i
	}
	token, _ := evm.ParseCanonicalAddress("0x4444444444444444444444444444444444444444")
	ti, e := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: scope, TokenContract: token, To: recipient, Amount: apiAmount(t, "100"), Fees: fees(100000)})
	if e != nil {
		t.Fatal(e)
	}
	tokenIntent, _ := evm.TokenIntent(ti)
	contract, _ := evm.ParseCanonicalAddress("0x5555555555555555555555555555555555555555")
	data, e := evm.NewCalldata([]byte{0xde, 0xad, 0xbe, 0xef})
	if e != nil {
		t.Fatal(e)
	}
	ci, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: scope, ContractAddress: contract, NativeValue: apiAmount(t, "0"), Calldata: data, Fees: fees(100000)})
	if e != nil {
		t.Fatal(e)
	}
	contractIntent, _ := evm.ContractIntent(ci)
	denied, _ := evm.ParseCanonicalAddress("0x3333333333333333333333333333333333333333")
	for idx, intent := range []evm.TransactionIntent{native(recipient), tokenIntent, contractIntent, native(denied)} {
		op := []string{"native-prepare", "token-prepare", "contract-prepare", "denied-prepare"}[idx]
		body, e := ic.EncodeIntent(intent)
		if e != nil {
			t.Fatal(e)
		}
		hash, _ := ic.HashIntent(intent)
		p := f.agentProof(t, identity.ActionTransactionPrepare, op, ref, hash)
		before := calls.Load()
		bad := p
		bad.Signature[0] ^= 1
		if w := call("/v1/transactions:prepare", body, bad); w.Code == 200 || calls.Load() != before {
			t.Fatal("bad proof reached RPC")
		}
		if idx == 0 {
			if _, e := node.evm[selection].prepare.PrepareRecorded(context.Background(), transactionapp.PrepareRequest{Intent: intent, Proof: p}, rejectTransactionAudit{}); e == nil {
				t.Fatal("audit failure committed prepare")
			}
		}
		w := call("/v1/transactions:prepare", body, p)
		if w.Code != 200 {
			t.Fatal("prepare", idx, w.Code, w.Body.String())
		}
		var prepared evm.PrepareResult
		if e = json.Unmarshal(w.Body.Bytes(), &prepared); e != nil {
			t.Fatal(e)
		}
		before = calls.Load()
		again := call("/v1/transactions:prepare", body, p)
		if again.Code != 200 || !bytes.Equal(w.Body.Bytes(), again.Body.Bytes()) || calls.Load() != before {
			t.Fatal("prepare retry changed plan or called RPC")
		}
		plan, e := plans.DecodePlan(prepared.Plan)
		if e != nil {
			t.Fatal(e)
		}
		nonce, _ := plan.Parameters().Nonce.Uint64()
		if nonce != uint64(9+idx) {
			t.Fatal("rollback or retry consumed nonce", nonce)
		}
		confirmation, e := cc.DecodeConfirmation(prepared.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		if idx == 0 && (fault == "variant-reuse" || fault == "variant-race-cancel" || strings.HasPrefix(fault, "variant-fill-")) {
			faultStore.armed.Store(true)
			runVariantScenario(t, f, client, filepath.Join(socketRoot, "run", "admin.sock"), rpc.URL, chainSimulation, confirmation, "", fault, faultStore)
			return
		}
		ch, _ := cc.HashConfirmation(confirmation)
		cp := f.agentProof(t, identity.ActionTransactionConfirm, op+"-confirm", ref, ch)
		path := "/v1/transactions/" + prepared.RequestID + ":confirm"
		if w := call("/v1/transactions/wrong-request:confirm", prepared.ConfirmationBody, cp); w.Code == 200 {
			t.Fatal("wrong path accepted")
		}
		if idx == 0 {
			if w := call(path+"-async", prepared.ConfirmationBody, cp); w.Code == http.StatusAccepted || w.Code == http.StatusOK {
				t.Fatal("Local HD request enrolled for asynchronous MPC")
			}
			if _, e := node.confirm.ConfirmRecorded(context.Background(), evm.ConfirmRequest{Body: confirmation, Proof: cp}, rejectTransactionAudit{}); e == nil {
				t.Fatal("audit failure committed confirmation")
			}
			if e = fixtureTransaction(func(tx storage.TxPorts) error {
				j, e := tx.Transactions().GetJob(tx.Context(), confirmation.Ref)
				if e != nil {
					return e
				}
				if j.State != job.Prepared {
					t.Fatal("partial confirmation survived")
				}
				if _, e = tx.Transactions().GetConfirmation(tx.Context(), confirmation.Ref); !errors.Is(e, core.ErrNotFound) {
					t.Fatal("partial confirmation receipt")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
		w = call(path, prepared.ConfirmationBody, cp)
		if w.Code != 200 {
			t.Fatal("confirm", idx, w.Code, w.Body.String())
		}
		var confirmed struct {
			ConfirmationCommitted bool             `json:"confirmation_committed"`
			Status                string           `json:"authorization_status"`
			Authorization         []byte           `json:"authorization"`
			Error                 *api.WalletError `json:"error"`
		}
		if e = json.Unmarshal(w.Body.Bytes(), &confirmed); e != nil {
			t.Fatal(e)
		}
		if !confirmed.ConfirmationCommitted {
			t.Fatal("confirmation missing")
		}
		if idx == 0 && (fault == "save-fail" || fault == "gate-unknown") {
			if confirmed.Status != "EXPOSED" || confirmed.Error == nil {
				t.Fatal("uncertain signing reported success", w.Body.String())
			}
			repeated := call(path, prepared.ConfirmationBody, cp)
			if !bytes.Equal(w.Body.Bytes(), repeated.Body.Bytes()) {
				t.Fatal("unknown retry changed outcome")
			}
			ph, _ := plans.HashPlan(confirmation.Plan)
			read := evm.PayloadReadBody{Ref: confirmation.Ref, OperationID: "unknown-payload-read", PlanHash: ph}
			if response, out := getPayload(read); response.StatusCode == 200 || out["raw_signed_transaction"] != "" {
				t.Fatal("unknown read exposed payload")
			}
			if faultStore.gates.Load() != 1 {
				t.Fatal("second signing attempt")
			}
			expectedPuts := int64(1)
			if fault == "gate-unknown" {
				expectedPuts = 0
			}
			if faultStore.puts.Load() != expectedPuts {
				t.Fatal("retried private/payload work")
			}
			if e = fixtureTransaction(func(tx storage.TxPorts) error {
				j, e := tx.Transactions().GetJob(tx.Context(), confirmation.Ref)
				if e != nil {
					return e
				}
				if j.State != job.SignatureUnknown || j.Result.ID != "" {
					t.Fatal("unknown job lost risk state")
				}
				entry, e := tx.Quota().Get(tx.Context(), confirmation.Ref)
				if e != nil {
					return e
				}
				if entry.State != quota.Exposed {
					t.Fatal("unknown exposure released")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			return
		}
		if idx < 3 {
			expectedStatus := "RESERVED"
			if enableSigning {
				expectedStatus = "EXPOSED"
			}
			if confirmed.Status != expectedStatus || confirmed.Error != nil {
				t.Fatal("authorization", idx, w.Body.String())
			}
			auth, e := qc.DecodeSignedAuthorization(confirmed.Authorization)
			if e != nil || auth.Receipt.Reservation.Ref.RequestID != prepared.RequestID {
				t.Fatal("wrong authorization", e)
			}
			repeated := call(path, prepared.ConfirmationBody, cp)
			if !bytes.Equal(w.Body.Bytes(), repeated.Body.Bytes()) {
				t.Fatal("confirmation retry changed authorization")
			}
			if enableSigning {
				ph, _ := plans.HashPlan(confirmation.Plan)
				read := evm.PayloadReadBody{Ref: confirmation.Ref, OperationID: core.OperationID("read-" + op), PlanHash: ph}
				beforeGates, beforePuts := faultStore.gates.Load(), faultStore.puts.Load()
				response, result := getPayload(read)
				if response.StatusCode != 200 || response.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("payload fetch", response.StatusCode)
				}
				again, result2 := getPayload(read)
				if again.StatusCode != 200 || result["raw_signed_transaction"] != result2["raw_signed_transaction"] {
					t.Fatal("unstable raw payload")
				}
				raw, e := hex.DecodeString(strings.TrimPrefix(result["raw_signed_transaction"], "0x"))
				if e != nil {
					t.Fatal(e)
				}
				var tx types.Transaction
				if e = tx.UnmarshalBinary(raw); e != nil {
					t.Fatal(e)
				}
				sender, e := types.Sender(types.NewLondonSigner(big.NewInt(1)), &tx)
				if e != nil || !strings.EqualFold(sender.Hex(), derived.Address) || tx.Nonce() != uint64(9+idx) || tx.Hash().Hex() != result["transaction_hash"] {
					t.Fatal("wrong signed transaction")
				}
				if beforeGates != faultStore.gates.Load() || beforePuts != faultStore.puts.Load() {
					t.Fatal("GET signed again")
				}
				if idx == 0 && strings.HasPrefix(fault, "variant-") {
					faultStore.armed.Store(true)
					runVariantScenario(t, f, client, filepath.Join(socketRoot, "run", "admin.sock"), rpc.URL, chainSimulation, confirmation, result["raw_signed_transaction"], fault, faultStore)
					return
				}
				chainTarget := 0
				if strings.Contains(fault, "token") {
					chainTarget = 1
				} else if strings.Contains(fault, "contract") {
					chainTarget = 2
				}
				if strings.HasPrefix(fault, "chain-") {
					requestBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": []string{result["raw_signed_transaction"]}})
					request, e := http.NewRequest("POST", rpc.URL, bytes.NewReader(requestBody))
					if e != nil {
						t.Fatal(e)
					}
					request.Header.Set("Content-Type", "application/json")
					request.Header.Set("X-Test-Client", "true")
					response, e := http.DefaultClient.Do(request)
					if e != nil {
						t.Fatal(e)
					}
					_ = response.Body.Close()
					if response.StatusCode != 200 {
						t.Fatal("client broadcast failed")
					}
				}
				if idx == chainTarget && strings.HasPrefix(fault, "chain-") {
					chainSimulation.set(&tx, 1)
					// Lock the wallet before checking chain state: only the instance audit lease
					// and public transaction anchor are needed for reconciliation/settlement.
					lock := f.body(identity.ActionWalletLock, "chain-wallet-lock", active.Wallet)
					if _, e = node.management.Lock(context.Background(), f.request(t, lock)); e != nil {
						t.Fatal(e)
					}
					rc, _ := canonical.NewReconcileRequestCodec()
					hash, _ := plans.HashPlan(confirmation.Plan)
					reconcile := func(op string) (evm.ReconcileResult, []byte) {
						t.Helper()
						body := evm.ReconcileBody{Ref: confirmation.Ref, OperationID: core.OperationID(op), PlanHash: hash}
						raw, e := rc.EncodeReconcile(body)
						if e != nil {
							t.Fatal(e)
						}
						digest, _ := rc.HashReconcile(body)
						proof := f.agentProof(t, identity.ActionTransactionReconcile, op, ref, digest)
						path := "/v1/transactions/" + prepared.RequestID + ":reconcile"
						beforeSign, beforePut := faultStore.gates.Load(), faultStore.puts.Load()
						response := call(path, raw, proof)
						if response.Code != 200 {
							t.Fatal("reconcile", response.Code, response.Body.String())
						}
						var result evm.ReconcileResult
						if e = json.Unmarshal(response.Body.Bytes(), &result); e != nil {
							t.Fatal(e)
						}
						if faultStore.gates.Load() != beforeSign || faultStore.puts.Load() != beforePut {
							t.Fatal("reconcile signed")
						}
						return result, response.Body.Bytes()
					}
					wrongChain.Store(true)
					unknown, _ := reconcile("reconcile-rpc-inconsistent")
					if unknown.Transaction.Finalized || unknown.Transaction.QuotaState != string(quota.Exposed) || unknown.Transaction.ChainState != string(evm.EvidenceUnknown) || unknown.Transaction.ChainReason == "" || unknown.Transaction.ChainReason != unknown.Reason {
						t.Fatal("bad RPC released risk", unknown)
					}
					wrongChain.Store(false)
					pending, _ := reconcile("reconcile-pending")
					if pending.Transaction.ChainState != string(evm.EvidencePending) || pending.Transaction.Finalized || pending.Transaction.QuotaState != string(quota.Exposed) {
						t.Fatal("pending evidence", pending)
					}
					chainSimulation.set(&tx, 2)
					included, _ := reconcile("reconcile-included")
					if included.Transaction.ChainState != string(evm.EvidenceConfirming) || included.Transaction.Finalized || included.Transaction.QuotaState != string(quota.Exposed) {
						t.Fatal("included prematurely settled", included)
					}
					chainSimulation.set(&tx, 3)
					finalized, _ := reconcile("reconcile-finalized")
					if !finalized.Transaction.Finalized || finalized.Transaction.QuotaState != string(quota.Settled) || finalized.Transaction.WinnerHash != tx.Hash().Hex() || finalized.Transaction.ChainReason != "" {
						t.Fatal("finalized", finalized)
					}
					var before []byte
					check := func() []byte {
						t.Helper()
						var data []byte
						if e := fixtureTransaction(func(ports storage.TxPorts) error {
							entry, e := ports.Quota().Get(ports.Context(), confirmation.Ref)
							if e != nil {
								return e
							}
							if entry.State != quota.Settled {
								t.Fatal("not settled")
							}
							if entry.Settlement == nil || entry.Settlement.Success == strings.HasSuffix(fault, "revert") || entry.Settlement.ActualGas != apiAmount(t, strconv.FormatUint(simulatedGas(&tx)*3, 10)) {
								t.Fatal("wrong receipt/gas settlement")
							}
							slot, e := ports.Nonces().Slot(ports.Context(), entry.Slot.Account, plan.Parameters().Nonce)
							if e != nil {
								return e
							}
							if slot.State != evm.NonceFinalized {
								t.Fatal("nonce not permanently consumed")
							}
							data, e = json.Marshal(entry)
							return e
						}); e != nil {
							t.Fatal(e)
						}
						return data
					}
					before = check()
					again, _ := reconcile("reconcile-finalized-again")
					if !again.Transaction.Finalized || !bytes.Equal(before, check()) {
						t.Fatal("double settlement")
					}
					chainSimulation.mu.Lock()
					chainSimulation.contradiction = true
					chainSimulation.mu.Unlock()
					contradicted, _ := reconcile("reconcile-contradiction")
					if !contradicted.RecoveryRequired || !contradicted.Transaction.RecoveryRequired || !bytes.Equal(before, check()) {
						t.Fatal("contradiction expanded risk or lost quarantine", contradicted)
					}
					if writes.Load() != 0 {
						t.Fatal("unexpected/write RPC")
					}
					return
				}

				if idx == 0 {
					wrong := read
					wrong.PlanHash[0] ^= 1
					wrong.OperationID = "wrong-plan-payload"
					if response, _ := getPayload(wrong); response.StatusCode == 200 {
						t.Fatal("wrong plan fetched raw")
					}
					wrong = read
					wrong.Ref.Wallet.WalletID = "other-wallet"
					wrong.OperationID = "other-wallet-payload"
					if response, _ := getPayload(wrong); response.StatusCode == 200 {
						t.Fatal("cross-wallet raw")
					}
				}
				if idx == 0 {
					retained = read
					retainedRaw = result["raw_signed_transaction"]
					if fault == "reports" {
						statusBody := evm.QueryBody{Action: identity.ActionTransactionRead, Environment: cfg.Environment, Wallet: ref, RequestID: confirmation.Ref.RequestID, OperationID: "before-report-status"}
						status, code, e := query(context.Background(), statusBody)
						if e != nil || code != 200 {
							t.Fatal("report status", code, e)
						}
						var beforeJob job.Job
						var beforeQuota []byte
						var beforeNonce evm.NonceLease
						if e = fixtureTransaction(func(tx storage.TxPorts) error {
							var e error
							beforeJob, e = tx.Transactions().GetJob(tx.Context(), confirmation.Ref)
							if e != nil {
								return e
							}
							snap, e := tx.Quota().Snapshot(tx.Context(), quota.Scope{Environment: cfg.Environment, Wallet: ref})
							if e != nil {
								return e
							}
							beforeQuota, e = json.Marshal(snap)
							if e != nil {
								return e
							}
							beforeNonce, e = tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: ref, RequestID: confirmation.Ref.RequestID})
							return e
						}); e != nil {
							t.Fatal(e)
						}
						bc, _ := canonical.NewBroadcastReportCodec()
						beforeRPC := calls.Load()
						for i, outcome := range []evm.BroadcastOutcome{evm.BroadcastSubmitted, evm.BroadcastFailed, evm.BroadcastTimedOut} {
							report := evm.BroadcastReport{Ref: confirmation.Ref, ReportID: "client-report-" + strconv.Itoa(i), PlanHash: beforeJob.Plan.Hash, Generation: confirmation.NonceGeneration, SigningAttemptID: status.Transaction.Attempt, Outcome: outcome, Failure: evm.BroadcastUnknown}
							if i == 0 {
								hint := evm.NewTransactionHash([32]byte{9})
								report.TransactionHash = &hint
								report.Failure = evm.BroadcastNoFailure
							} else if i == 1 {
								report.Failure = evm.BroadcastRejected
							}
							body, e := bc.EncodeBroadcastReport(report)
							if e != nil {
								t.Fatal(e)
							}
							h, _ := bc.HashBroadcastReport(report)
							proof := f.agentProof(t, identity.ActionTransactionReportBroadcast, "client-report-proof-"+strconv.Itoa(i), ref, identity.MessageDigest(h))
							if i == 0 {
								if _, e = node.broadcast.ReportRecorded(context.Background(), evm.BroadcastRequest{Body: report, Proof: proof}, rejectBroadcastAudit{}); e == nil {
									t.Fatal("report audit failure committed")
								}
							}
							path := "/v1/transactions/" + prepared.RequestID + ":report-broadcast"
							one := call(path, body, proof)
							if one.Code != 200 {
								t.Fatal("report", one.Code, one.Body.String())
							}
							two := call(path, body, proof)
							if two.Code != 200 || !bytes.Equal(one.Body.Bytes(), two.Body.Bytes()) {
								t.Fatal("report retry changed observation")
							}
						}
						if calls.Load() != beforeRPC {
							t.Fatal("report queried or broadcast RPC")
						}
						if e = fixtureTransaction(func(tx storage.TxPorts) error {
							j, e := tx.Transactions().GetJob(tx.Context(), confirmation.Ref)
							if e != nil {
								return e
							}
							if j != beforeJob {
								t.Fatal("report changed job")
							}
							snap, e := tx.Quota().Snapshot(tx.Context(), quota.Scope{Environment: cfg.Environment, Wallet: ref})
							if e != nil {
								return e
							}
							raw, e := json.Marshal(snap)
							if e != nil {
								return e
							}
							if !bytes.Equal(raw, beforeQuota) {
								t.Fatal("report changed quota/exposure")
							}
							nonce, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: ref, RequestID: confirmation.Ref.RequestID})
							if e != nil {
								return e
							}
							if nonce != beforeNonce {
								t.Fatal("report changed nonce")
							}
							latest, e := tx.Observations().LatestReport(tx.Context(), confirmation.Ref)
							if e != nil {
								return e
							}
							if latest.Receipt.Sequence != 3 {
								t.Fatal("duplicate observation")
							}
							return nil
						}); e != nil {
							t.Fatal(e)
						}
						statusBody.OperationID = "after-report-status"
						view, code, e := query(context.Background(), statusBody)
						if e != nil || code != 200 || view.Transaction.ClientBroadcast != "TIMED_OUT" || view.Transaction.TransactionHash != result["transaction_hash"] || view.Transaction.QuotaState != string(quota.Exposed) || view.Transaction.Finalized {
							t.Fatal("untrusted report replaced chain authority", code, e, view.Transaction, result["transaction_hash"])
						}
					}
					if fault == "queries" {
						b := evm.QueryBody{Action: identity.ActionTransactionRead, Environment: cfg.Environment, Wallet: ref, RequestID: confirmation.Ref.RequestID, OperationID: "query-signed-status"}
						status, code, e := query(context.Background(), b)
						if e != nil || code != 200 || status.Transaction == nil || status.Transaction.State != "SIGNED" || status.Transaction.TransactionHash != result["transaction_hash"] {
							t.Fatal("status", code, e)
						}
						b.RequestID = ""
						b.OperationID = "query-list"
						b.Limit = 1
						listed, code, e := query(context.Background(), b)
						if e != nil || code != 200 || len(listed.Transactions) != 1 || listed.Transactions[0].RequestID != confirmation.Ref.RequestID {
							t.Fatal("list", code, e)
						}
						cursor := uint64(0)
						seen := map[string]bool{}
						for page := 0; cursor < status.Cursor && page < 40; page++ {
							b = evm.QueryBody{Action: identity.ActionEventsRead, Environment: cfg.Environment, Wallet: ref, OperationID: core.OperationID("query-events-" + strconv.Itoa(page)), After: cursor, Limit: 3}
							events, code, e := query(context.Background(), b)
							if e != nil || code != 200 || events.Cursor <= cursor {
								t.Fatal("events cursor", code, e)
							}
							cursor = events.Cursor
							for _, event := range events.Events {
								if event.RequestID != confirmation.Ref.RequestID || strings.HasPrefix(event.Kind, "WALLET_") {
									t.Fatal("private/other event")
								}
								seen[event.Kind] = true
							}
						}
						for _, kind := range []string{"PREPARED", "AGENT_CONFIRMED", "AUTHORIZED", "EXPOSURE_LOCKED", "SIGNED"} {
							if !seen[kind] {
								t.Fatal("missing event", kind)
							}
						}
						b = evm.QueryBody{Action: identity.ActionTransactionWait, Environment: cfg.Environment, Wallet: ref, RequestID: confirmation.Ref.RequestID, OperationID: "query-wait-timeout", After: status.Cursor, TimeoutSeconds: 1}
						beforeGate, beforePut, beforeRPC := faultStore.gates.Load(), faultStore.puts.Load(), calls.Load()
						waited, code, e := query(context.Background(), b)
						if e != nil || code != 200 || !waited.TimedOut || waited.Changed {
							t.Fatal("wait timeout", code, e)
						}
						b.OperationID = "query-wait-cancel"
						ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
						_, _, e = query(ctx, b)
						cancel()
						if e == nil {
							t.Fatal("wait ignored cancel")
						}
						if beforeGate != faultStore.gates.Load() || beforePut != faultStore.puts.Load() || beforeRPC != calls.Load() {
							t.Fatal("query invoked signer or RPC")
						}
					}

				}
				if e = fixtureTransaction(func(tx storage.TxPorts) error {
					op, e := tx.Operations().Get(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}, OperationID: read.OperationID})
					if e != nil {
						return e
					}
					var metadata map[string]any
					if e = json.Unmarshal(op.Result, &metadata); e != nil {
						return e
					}
					if len(metadata) != 2 || metadata["transaction_hash"] != result["transaction_hash"] {
						t.Fatal("raw escaped into replay result")
					}
					return nil
				}); e != nil {
					t.Fatal(e)
				}
			}
			if enableSigning && faultStore.puts.Load() != int64(idx+1) {
				t.Fatal("repeated signed request rewrote encrypted raw")
			}
		} else if confirmed.Status != "NOT_AUTHORIZED" || confirmed.Error == nil || len(confirmed.Authorization) != 0 {
			t.Fatal("policy denial reported success")
		}
		if calls.Load() != before {
			t.Fatal("confirmation allocated nonce or queried RPC")
		}
	}
	if writes.Load() != 0 {
		t.Fatal("unexpected/write RPC")
	}
	if e = fixtureTransaction(func(tx storage.TxPorts) error {
		snap, e := tx.Quota().Snapshot(tx.Context(), quota.Scope{Environment: cfg.Environment, Wallet: ref})
		if e != nil {
			return e
		}
		if enableSigning {
			for _, entry := range snap.Entries {
				if entry.State != quota.Exposed {
					t.Fatal("signed risk was not exposed")
				}
				current, e := tx.Transactions().GetJob(tx.Context(), entry.Ref)
				if e != nil {
					return e
				}
				if current.State != job.Signed || current.Result.ID == "" {
					t.Fatal("not durably signed")
				}
				encrypted, _, e := tx.Secrets().Get(tx.Context(), secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}, Type: secret.SecretRawTransaction, LogicalKey: current.Result.ID})
				if e != nil {
					return e
				}
				if len(encrypted.Ciphertext) < 100 {
					t.Fatal("payload not encrypted")
				}
			}
		}
		if len(snap.Entries) != 3 {
			t.Fatal("duplicate or denied reservation")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	wrongChain.Store(true)
	intent := native(recipient)
	h, _ := ic.HashIntent(intent)
	if _, e = node.management.Prepare(context.Background(), intent, f.agentProof(t, identity.ActionTransactionPrepare, "wrong-rpc-chain", ref, h)); e == nil {
		t.Fatal("wrong RPC chain accepted")
	}
	if enableSigning {
		// Corrupted ciphertext fails closed; restoring the exact original encrypted
		// artifact permits the same immutable bytes without a signing attempt.
		var k secret.SecretKey
		var encrypted secret.EncryptedSecretEnvelope
		var version core.StateVersion
		if e = fixtureTransaction(func(tx storage.TxPorts) error {
			j, e := tx.Transactions().GetJob(tx.Context(), retained.Ref)
			if e != nil {
				return e
			}
			k = secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}, Type: secret.SecretRawTransaction, LogicalKey: j.Result.ID}
			encrypted, version, e = tx.Secrets().Get(tx.Context(), k)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		corrupted := encrypted.Clone()
		corrupted.Ciphertext[0] ^= 1
		if e = fixtureTransaction(func(tx storage.TxPorts) error {
			_, e := tx.Secrets().Put(tx.Context(), k, &version, corrupted)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		retained.OperationID = "corrupted-payload-read"
		if response, _ := getPayload(retained); response.StatusCode == 200 {
			t.Fatal("corrupted ciphertext exposed")
		}
		version++
		if e = fixtureTransaction(func(tx storage.TxPorts) error {
			_, e := tx.Secrets().Put(tx.Context(), k, &version, encrypted)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		// Restart with no leases. Read must not query RPC, create Gate or sign.
		if e = server.Close(context.Background()); e != nil {
			t.Fatal(e)
		}
		transport.CloseIdleConnections()
		node.Close()
		if e = f.cfg.keys.Close(context.Background()); e != nil {
			t.Fatal(e)
		}
		keys, e := NewKeyRuntime(f.s, cfg.InstanceID, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer keys.Close(context.Background())
		node, e = NewLocalNode(context.Background(), f.s, keys, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer node.Close()
		f.n = node
		server, e = NewLocalAPI(context.Background(), node, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer server.Close(context.Background())
		retained.OperationID = "sealed-payload-read"
		if response, _ := getPayload(retained); response.StatusCode == 200 {
			t.Fatal("restart recovered lease")
		}
		b = f.body(identity.ActionInstanceUnseal, "payload-restart-unseal", nil)
		b.InputID = "payload-restart-input-000000000001"
		if _, e = node.management.Unseal(context.Background(), f.request(t, b), model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
			t.Fatal(e)
		}
		b = f.body(identity.ActionWalletUnlock, "payload-restart-unlock", active.Wallet)
		b.InputID = "payload-restart-input-000000000002"
		if _, e = node.management.Unlock(context.Background(), f.request(t, b), model.Input{Password: f.password}); e != nil {
			t.Fatal(e)
		}
		before := calls.Load()
		retained.OperationID = "restarted-payload-read"
		response, result := getPayload(retained)
		if response.StatusCode != 200 || result["raw_signed_transaction"] != retainedRaw || calls.Load() != before {
			t.Fatal("restart did not return same offline payload", response.StatusCode)
		}
		b = f.body(identity.ActionWalletLock, "payload-owner-lock", active.Wallet)
		lockRequest := f.request(t, b)
		var waited chan evm.QueryResult
		if fault == "queries" {
			qb := evm.QueryBody{Action: identity.ActionTransactionRead, Environment: cfg.Environment, Wallet: ref, RequestID: retained.Ref.RequestID, OperationID: "query-restarted-status"}
			snapshot, code, e := query(context.Background(), qb)
			if e != nil || code != 200 || snapshot.Transaction.TransactionHash != result["transaction_hash"] {
				t.Fatal("restarted query", code, e)
			}
			qb.Action = identity.ActionTransactionWait
			qb.OperationID = "query-wake-on-lock"
			qb.After = snapshot.Cursor
			qb.TimeoutSeconds = 4
			waited = make(chan evm.QueryResult, 1)
			go func() { out, _, _ := query(context.Background(), qb); waited <- out }()
			time.Sleep(75 * time.Millisecond)
		}
		for retry := 0; retry < 30; retry++ {
			_, e = node.management.Lock(context.Background(), lockRequest)
			if !errors.Is(e, core.ErrTransactionInUse) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if e != nil {
			t.Fatal(e)
		}
		if waited != nil {
			select {
			case out := <-waited:
				if !out.Changed || out.TimedOut || out.Transaction == nil || out.Transaction.WalletState != core.WalletLocked {
					t.Fatal("wait blocked lock or missed committed change")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("wait stuck")
			}
		}
		if e = fixtureTransaction(func(tx storage.TxPorts) error {
			anchor, e := tx.Audits().Get(tx.Context(), audit.Chain{Environment: retained.Ref.Environment, Wallet: retained.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(retained.Ref.RequestID)).ID(retained.Ref.Wallet))
			if e != nil {
				return e
			}
			if anchor.Event.Fact.Kind != audit.SignedPayloadStored || "0x"+hex.EncodeToString(anchor.Event.Fact.StateHash[:]) != result["transaction_hash"] {
				t.Fatal("locked wallet lost public transaction hash")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		retained.OperationID = "locked-payload-read"
		if response, _ := getPayload(retained); response.StatusCode == 200 {
			t.Fatal("locked wallet exposed raw")
		}
		fields := f.nextPolicy(t, ref)
		fields.Agent.Status = identity.CredentialRevoked
		if _, e = node.management.WritePolicy(context.Background(), f.policyRequest(t, fields, "payload-agent-revoke", 0), identity.ActionAgentRevoke); e != nil {
			t.Fatal(e)
		}
		retained.OperationID = "revoked-payload-read"
		if response, _ := getPayload(retained); response.StatusCode == 200 {
			t.Fatal("revoked Agent exposed raw")
		}
	}

}

type rejectTransactionAudit struct{}

func (rejectTransactionAudit) RecordPrepared(context.Context, storage.TxPorts, evm.PreparedRecord) error {
	return core.ErrStorageFailure
}
func (rejectTransactionAudit) RecordConfirmation(context.Context, storage.TxPorts, evm.ConfirmationRecord) error {
	return core.ErrStorageFailure
}

type rejectBroadcastAudit struct{}

func (rejectBroadcastAudit) RecordBroadcast(context.Context, storage.TxPorts, evm.BroadcastObservation) error {
	return core.ErrStorageFailure
}
