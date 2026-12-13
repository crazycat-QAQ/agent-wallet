//go:build (linux || darwin) && evmintegration

package composition

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// A deliberately small test-only ERC20 transfer/approve runtime: selectors,
// balance/allowance mappings, underflow rejection and actual Transfer/Approval.
// Genesis preinstalls code/storage, so no deployment/signing bypass is involved.
func testTokenRuntime() []byte {
	b := []byte{}
	op := func(v ...byte) { b = append(b, v...) }
	push := func(v uint64) {
		if v < 256 {
			op(0x60, byte(v))
		} else {
			op(0x61, byte(v>>8), byte(v))
		}
	}
	load := func(p uint64) { push(p); op(0x51) }
	store := func(p uint64) { push(p); op(0x52) }
	jumpFix := []int{}
	failJump := func() { op(0x61, 0, 0, 0x57); jumpFix = append(jumpFix, len(b)-3) }
	push(0)
	op(0x35)
	push(224)
	op(0x1c, 0x80, 0x63, 0x09, 0x5e, 0xa7, 0xb3, 0x14, 0x61, 0, 0, 0x57)
	approveFix := len(b) - 3
	op(0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x15)
	failJump()
	push(36)
	op(0x35)
	store(0x80)
	push(4)
	op(0x35)
	store(0xa0)
	op(0x33)
	store(0)
	push(0)
	store(32)
	push(64)
	push(0)
	op(0x20)
	store(0xc0)
	load(0xc0)
	op(0x54)
	store(0x100)
	load(0x100)
	load(0x80)
	op(0x11)
	failJump()
	load(0x80)
	load(0x100)
	op(0x03)
	load(0xc0)
	op(0x55)
	load(0xa0)
	store(0)
	push(0)
	store(32)
	push(64)
	push(0)
	op(0x20)
	store(0xe0)
	load(0xe0)
	op(0x54)
	load(0x80)
	op(0x01)
	load(0xe0)
	op(0x55)
	load(0x80)
	store(0)
	load(0xa0)
	op(0x33, 0x7f)
	b = append(b, crypto.Keccak256([]byte("Transfer(address,address,uint256)"))...)
	push(32)
	push(0)
	op(0xa3)
	push(1)
	store(0)
	push(32)
	push(0)
	op(0xf3)
	approve := len(b)
	op(0x5b, 0x50, 0x33) // JUMPDEST, discard selector, owner=CALLER
	store(0)
	push(1)
	store(32)
	push(64)
	push(0)
	op(0x20)
	store(0xc0) // keccak(owner, allowance mapping slot 1)
	push(4)
	op(0x35)
	store(0)
	load(0xc0)
	store(32)
	push(64)
	push(0)
	op(0x20)
	store(0xc0) // keccak(spender, owner mapping)
	push(36)
	op(0x35)
	load(0xc0)
	op(0x55)
	push(36)
	op(0x35)
	store(0)
	push(4)
	op(0x35, 0x33, 0x7f)
	b = append(b, crypto.Keccak256([]byte("Approval(address,address,uint256)"))...)
	push(32)
	push(0)
	op(0xa3)
	push(1)
	store(0)
	push(32)
	push(0)
	op(0xf3)
	fail := len(b)
	op(0x5b)
	push(0)
	push(0)
	op(0xfd)
	for _, p := range jumpFix {
		b[p] = byte(fail >> 8)
		b[p+1] = byte(fail)
	}
	b[approveFix], b[approveFix+1] = byte(approve>>8), byte(approve)
	return b
}

// Records which entry executed at slot 0: method=1, fallback=2, receive=3,
// nested call=4. The nested target independently writes its own slot 0.
func testTrustedRuntime(callee common.Address) []byte {
	b := []byte{0x36, 0x15, 0x61, 0, 0, 0x57, 0x60, 0, 0x35, 0x60, 224, 0x1c,
		0x80, 0x63, 0xde, 0xad, 0xbe, 0xef, 0x14, 0x61, 0, 0, 0x57,
		0x80, 0x63, 0xca, 0xfe, 0xba, 0xbe, 0x14, 0x61, 0, 0, 0x57,
		0x50, 0x60, 2, 0x60, 0, 0x55, 0x00}
	method := len(b)
	b = append(b, 0x5b, 0x50, 0x60, 1, 0x60, 0, 0x55, 0x00)
	receive := len(b)
	b = append(b, 0x5b, 0x60, 3, 0x60, 0, 0x55, 0x00)
	nested := len(b)
	b = append(b, 0x5b, 0x50, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73)
	b = append(b, callee.Bytes()...)
	b = append(b, 0x5a, 0xf1, 0x15, 0x61, 0, 0, 0x57)
	failFix := len(b) - 3
	b = append(b, 0x60, 4, 0x60, 0, 0x55, 0x00)
	fail := len(b)
	b = append(b, 0x5b, 0x60, 0, 0x60, 0, 0xfd)
	for _, fix := range []struct{ at, target int }{{3, receive}, {20, method}, {31, nested}, {failFix, fail}} {
		b[fix.at], b[fix.at+1] = byte(fix.target>>8), byte(fix.target)
	}
	return b
}
func TestChapter8ActualEVMExecution(t *testing.T) {
	ctx := context.Background()
	f := newManagementFixture(t)
	active := f.active(t)
	f.unlock(t, active.Wallet)
	selection := chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}
	ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: active.Wallet.WalletID}
	dc, _ := canonical.NewAddressDerivationCodec()
	db := address.DeriveBody{Environment: "test", Wallet: ref, Selection: selection, OperationID: "actual-evm-address"}
	h, _ := dc.HashDerivation(db)
	derived, e := f.n.management.Derive(ctx, db, f.agentProof(t, identity.ActionAddressDerive, string(db.OperationID), ref, h))
	if e != nil {
		t.Fatal(e)
	}
	sender := common.HexToAddress(derived.Address)
	token := common.HexToAddress("0x4444444444444444444444444444444444444444")
	trusted := common.HexToAddress("0x5555555555555555555555555555555555555555")
	callee := common.HexToAddress("0x6666666666666666666666666666666666666666")
	recipient := common.HexToAddress("0x1111111111111111111111111111111111111111")
	slot := crypto.Keccak256Hash(append(common.LeftPadBytes(sender.Bytes(), 32), make([]byte, 32)...))
	backend := simulated.NewBackend(types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether)), Nonce: 9}, token: {Code: testTokenRuntime(), Storage: map[common.Hash]common.Hash{slot: common.BigToHash(big.NewInt(1000))}}, trusted: {Code: testTrustedRuntime(callee)}, callee: {Code: []byte{0x60, 4, 0x60, 0, 0x55, 0x00}}}, func(n *node.Config, c *ethconfig.Config) {
		chainConfig := *params.AllDevChainProtocolChanges
		chainConfig.ChainID = big.NewInt(1)
		chainConfig.BogotaTime = nil // fixed test fork: Osaka, no later storage repricing
		c.Genesis.Config = &chainConfig
		c.Genesis.BaseFee = big.NewInt(1)
		c.Miner.GasPrice = big.NewInt(1)
	})
	defer backend.Close()
	eth := backend.Client()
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
		var value any
		var err error
		number := func(raw json.RawMessage) *big.Int {
			var s string
			_ = json.Unmarshal(raw, &s)
			if s == "latest" || s == "pending" {
				return nil
			}
			x := new(big.Int)
			x.SetString(s[2:], 16)
			return x
		}
		switch q.Method {
		case "eth_chainId":
			value = "0x1"
		case "eth_getBlockByNumber":
			n := number(q.Params[0])
			header, e := eth.HeaderByNumber(ctx, n)
			err = e
			if e == nil {
				m := chainMap(header)
				m["hash"] = header.Hash()
				var full bool
				_ = json.Unmarshal(q.Params[1], &full)
				if full {
					block, e := eth.BlockByNumber(ctx, n)
					err = e
					xs := []any{}
					if e == nil {
						for _, tx := range block.Transactions() {
							xs = append(xs, chainMap(tx))
						}
					}
					m["transactions"] = xs
				}
				value = m
			}
		case "eth_getTransactionCount":
			var a, tag string
			_ = json.Unmarshal(q.Params[0], &a)
			_ = json.Unmarshal(q.Params[1], &tag)
			var n uint64
			if tag == "pending" {
				n, err = eth.PendingNonceAt(ctx, common.HexToAddress(a))
			} else {
				n, err = eth.NonceAt(ctx, common.HexToAddress(a), number(q.Params[1]))
			}
			value = "0x" + strconv.FormatUint(n, 16)
		case "eth_getBalance":
			var a string
			_ = json.Unmarshal(q.Params[0], &a)
			var balance *big.Int
			balance, err = eth.BalanceAt(ctx, common.HexToAddress(a), number(q.Params[1]))
			if err == nil {
				value = "0x" + balance.Text(16)
			}
		case "eth_getTransactionByHash":
			var hash string
			_ = json.Unmarshal(q.Params[0], &hash)
			tx, pending, e := eth.TransactionByHash(ctx, common.HexToHash(hash))
			err = e
			if e == nil {
				m := chainMap(tx)
				m["blockHash"] = nil
				m["blockNumber"] = nil
				if !pending {
					receipt, e := eth.TransactionReceipt(ctx, tx.Hash())
					err = e
					if e == nil {
						m["blockHash"] = receipt.BlockHash
						m["blockNumber"] = "0x" + receipt.BlockNumber.Text(16)
						m["transactionIndex"] = "0x" + strconv.FormatUint(uint64(receipt.TransactionIndex), 16)
					}
				}
				value = m
			}
		case "eth_getTransactionReceipt":
			var hash string
			_ = json.Unmarshal(q.Params[0], &hash)
			var receipt *types.Receipt
			receipt, err = eth.TransactionReceipt(ctx, common.HexToHash(hash))
			if err == nil {
				value = chainMap(receipt)
			}
		case "eth_sendRawTransaction":
			t.Error("walletd attempted first broadcast")
			w.WriteHeader(400)
			return
		default:
			w.WriteHeader(400)
			return
		}
		if err == ethereum.NotFound {
			err = nil
			value = nil
		}
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32000, "message": "fixture unavailable"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": value})
	}))
	defer rpc.Close()
	f.n.Close()
	cfg := f.cfg.cfg
	cfg.EVMRPCProfiles = []evm.RPCSettings{{Selection: selection, Endpoint: rpc.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 8, MaxBlockTransactions: 32, Finality: evm.FinalityConfirmations, Confirmations: 2}}
	fee := func(g uint64) evm.EIP1559FeeBounds {
		gas, _ := evm.NewGasLimit(g)
		return evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "20"), MaxPriorityFeePerGas: apiAmount(t, "2")}
	}
	cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: fee(21000), ERC20: fee(100000), Contract: fee(90000)}, MaxOutstanding: 8}
	f.n, e = NewLocalNode(ctx, f.s, f.cfg.keys, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer f.n.Close()
	b := f.body(identity.ActionInstanceUnseal, "actual-evm-unseal", nil)
	b.InputID = "actual-evm-secret-input-00000000001"
	if _, e = f.n.management.Unseal(ctx, f.request(t, b), model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
		t.Fatal(e)
	}
	ic, _ := canonical.NewEVMIntentCodec()
	cc, _ := canonical.NewEVMConfirmationCodec()
	pc, _ := canonical.NewEVMPlanCodec()
	aborts, _ := canonical.NewEVMAbortCodec()
	source := evm.IntentScope{Selection: selection, From: address.Ref{Wallet: ref, AddressID: derived.AddressID}}
	approveData := append([]byte{0x09, 0x5e, 0xa7, 0xb3}, common.LeftPadBytes(recipient.Bytes(), 32)...)
	approveData = append(approveData, common.LeftPadBytes(big.NewInt(1000000).Bytes(), 32)...)
	deniedApproval := func(op string, locked bool) {
		t.Helper()
		data, _ := evm.NewCalldata(approveData)
		call, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: source, ContractAddress: evm.NewAddress([20]byte(token)), NativeValue: apiAmount(t, "0"), Calldata: data, Fees: fee(100000)})
		if e != nil {
			t.Fatal(e)
		}
		intent, _ := evm.ContractIntent(call)
		h, _ := ic.HashIntent(intent)
		prepared, e := f.n.management.Prepare(ctx, intent, f.agentProof(t, identity.ActionTransactionPrepare, op, ref, h))
		if locked {
			if !errors.Is(e, core.LocalWalletLocked) {
				t.Fatal("policy change must revoke the old wallet lease", e)
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		body, e := cc.DecodeConfirmation(prepared.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		ch, _ := cc.HashConfirmation(body)
		out, _, e := f.n.management.Confirm(ctx, evm.ConfirmRequest{Body: body, Proof: f.agentProof(t, identity.ActionTransactionConfirm, op+"-confirm", ref, ch)})
		if !errors.Is(e, core.ErrAuthorizationDenied) || out.Job.Attempt.ID != "" || out.AuthorizationState != "" {
			t.Fatal("token whitelist implied trusted approval or bypassed revocation", e)
		}
		ph, _ := pc.HashPlan(body.Plan)
		abort := evm.AbortBody{Ref: body.Ref, PlanHash: ph, Generation: body.NonceGeneration, JobVersion: out.Job.Version, Reason: evm.AbortCancel}
		ah, _ := aborts.HashAbort(abort)
		proof := f.agentProof(t, identity.ActionTransactionCancel, op+"-abort", ref, ah)
		if _, e := f.n.management.AbortTransaction(ctx, evm.AbortRequest{Body: abort, Agent: &proof}); e != nil {
			t.Fatal(e)
		}
	}
	b = f.body(identity.ActionWalletUnlock, "actual-evm-before-trust-unlock", active.Wallet)
	b.InputID = "actual-evm-secret-input-00000000003"
	if _, e = f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); e != nil {
		t.Fatal(e)
	}
	deniedApproval("evm-untrusted-approve", false)
	// A token whitelist alone must not allow approve. Grant the exact token
	// contract all-method trust through a real new Owner-signed policy.
	fields := f.nextPolicy(t, ref)
	fields.Rules.EVM[0].TrustedCalls = []evm.TrustedContractPolicy{
		{Contract: evm.NewAddress([20]byte(token)), Methods: evm.AllContractMethods, Accounting: evm.OuterTransactionOnly},
		{Contract: evm.NewAddress([20]byte(trusted)), Methods: evm.AllContractMethods, Accounting: evm.OuterTransactionOnly},
	}
	policyResult, e := f.n.management.WritePolicy(ctx, f.policyRequest(t, fields, "actual-evm-trusted-token", 0), identity.ActionPolicyWrite)
	if e != nil {
		t.Fatal(e)
	}
	active.Wallet.Version = policyResult.WalletVersion
	b = f.body(identity.ActionWalletUnlock, "actual-evm-unlock", active.Wallet)
	b.InputID = "actual-evm-secret-input-00000000002"
	if _, e = f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); e != nil {
		t.Fatal(e)
	}
	reads, _ := canonical.NewPayloadReadCodec()
	reconcile, _ := canonical.NewReconcileRequestCodec()
	for i, kind := range []string{"native", "token", "trusted", "fallback", "receive", "nested", "approve", "revert"} {
		var intent evm.TransactionIntent
		switch kind {
		case "native":
			v, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: source, To: evm.NewAddress([20]byte(recipient)), Amount: apiAmount(t, "1"), Fees: fee(100000)})
			if e != nil {
				t.Fatal(e)
			}
			intent, _ = evm.NativeIntent(v)
		case "token", "revert":
			amount := "100"
			if kind == "revert" {
				amount = "2000"
			}
			v, e := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: source, TokenContract: evm.NewAddress([20]byte(token)), To: evm.NewAddress([20]byte(recipient)), Amount: apiAmount(t, amount), Fees: fee(100000)})
			if e != nil {
				t.Fatal(e)
			}
			intent, _ = evm.TokenIntent(v)
		case "trusted", "fallback", "receive", "nested", "approve":
			target, value, call := trusted, "0", []byte{0xde, 0xad, 0xbe, 0xef}
			switch kind {
			case "fallback":
				call = []byte{0xfe, 0xed, 0xfa, 0xce}
			case "receive":
				call, value = nil, "1"
			case "nested":
				call = []byte{0xca, 0xfe, 0xba, 0xbe}
			case "approve":
				target = token
				call = approveData
			}
			data, _ := evm.NewCalldata(call)
			v, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: source, ContractAddress: evm.NewAddress([20]byte(target)), NativeValue: apiAmount(t, value), Calldata: data, Fees: fee(100000)})
			if e != nil {
				t.Fatal(e)
			}
			intent, _ = evm.ContractIntent(v)
		}
		op := "evm-" + kind
		hash, _ := ic.HashIntent(intent)
		prepared, e := f.n.management.Prepare(ctx, intent, f.agentProof(t, identity.ActionTransactionPrepare, op, ref, hash))
		if e != nil {
			t.Fatal(kind, "prepare", e)
		}
		c, e := cc.DecodeConfirmation(prepared.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		ch, _ := cc.HashConfirmation(c)
		out, _, e := f.n.management.Confirm(ctx, evm.ConfirmRequest{Body: c, Proof: f.agentProof(t, identity.ActionTransactionConfirm, op+"-confirm", ref, ch)})
		if e != nil || out.Job.State != "SIGNED" {
			t.Fatal(kind, "sign", e)
		}
		ph, _ := pc.HashPlan(c.Plan)
		read := evm.PayloadReadBody{Ref: c.Ref, OperationID: core.OperationID(op + "-read"), PlanHash: ph}
		rh, _ := reads.HashPayloadRead(read)
		var signed types.Transaction
		e = f.n.management.WithSignedPayload(ctx, read, f.agentProof(t, identity.ActionTransactionSignedPayload, string(read.OperationID), ref, rh), func(_ context.Context, _ string, raw secret.SecretBytes) error {
			return raw.Use(func(value []byte) error { return signed.UnmarshalBinary(value) })
		})
		if e != nil {
			t.Fatal(e)
		}
		if signed.Nonce() != uint64(9+i) {
			t.Fatal("wrong actual nonce")
		}
		if e = eth.SendTransaction(ctx, &signed); e != nil {
			t.Fatal(kind, "client broadcast", e)
		}
		var receipt *types.Receipt
		for attempt := 0; attempt < 20; attempt++ {
			backend.Commit()
			receipt, e = eth.TransactionReceipt(ctx, signed.Hash())
			if e == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		backend.Commit()
		if e != nil {
			t.Fatal(kind, "receipt", e)
		}
		if (receipt.Status == 0) != (kind == "revert") {
			callResult, callError := eth.CallContract(ctx, ethereum.CallMsg{From: sender, To: signed.To(), Data: signed.Data(), Gas: 1000000}, nil)
			storageValue, _ := eth.StorageAt(ctx, token, slot, nil)
			estimate, estimateError := eth.EstimateGas(ctx, ethereum.CallMsg{From: sender, To: signed.To(), Data: signed.Data(), Gas: 1000000})
			t.Fatal(kind, "unexpected EVM execution", receipt.Status, receipt.GasUsed, estimate, estimateError, callError, hex.EncodeToString(callResult), hex.EncodeToString(storageValue))
		}
		body := evm.ReconcileBody{Ref: c.Ref, OperationID: core.OperationID(op + "-reconcile"), PlanHash: ph}
		h, _ := reconcile.HashReconcile(body)
		result, e := f.n.management.Reconcile(ctx, body, f.agentProof(t, identity.ActionTransactionReconcile, string(body.OperationID), ref, h))
		if e != nil || !result.Transaction.Finalized || result.Transaction.ReceiptSuccess == nil || *result.Transaction.ReceiptSuccess != (kind != "revert") {
			t.Fatal(kind, "actual EVM finality", e, result)
		}
		switch kind {
		case "trusted", "fallback", "receive", "nested":
			expected := map[string]int64{"trusted": 1, "fallback": 2, "receive": 3, "nested": 4}[kind]
			state, e := eth.StorageAt(ctx, trusted, common.Hash{}, nil)
			if e != nil || new(big.Int).SetBytes(state).Cmp(big.NewInt(expected)) != 0 {
				t.Fatal(kind, "entry did not execute", e)
			}
			if kind == "nested" {
				state, e = eth.StorageAt(ctx, callee, common.Hash{}, nil)
				if e != nil || new(big.Int).SetBytes(state).Cmp(big.NewInt(4)) != 0 {
					t.Fatal("nested CALL did not execute", e)
				}
			}
		case "approve":
			base := crypto.Keccak256Hash(append(common.LeftPadBytes(sender.Bytes(), 32), common.LeftPadBytes([]byte{1}, 32)...))
			allowanceSlot := crypto.Keccak256Hash(append(common.LeftPadBytes(recipient.Bytes(), 32), base.Bytes()...))
			allowance, e := eth.StorageAt(ctx, token, allowanceSlot, nil)
			if e != nil || new(big.Int).SetBytes(allowance).Cmp(big.NewInt(1000000)) != 0 {
				t.Fatal("approve allowance not executed", e)
			}
			if len(receipt.Logs) != 1 || receipt.Logs[0].Topics[0] != crypto.Keccak256Hash([]byte("Approval(address,address,uint256)")) {
				t.Fatal("missing Approval log")
			}
			if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				entry, e := tx.Quota().Get(tx.Context(), c.Ref)
				if e != nil {
					return e
				}
				if entry.EVM.Operation != evm.TrustedContractCall || entry.EVM.Token != nil || entry.EVM.Trusted == nil || entry.Settlement == nil || !entry.Settlement.Success {
					t.Fatal("approve invented transfer quota/accounting")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
	}
	balance, e := eth.BalanceAt(ctx, recipient, nil)
	if e != nil || balance.Cmp(big.NewInt(1)) != 0 {
		t.Fatal("native did not execute", e)
	}
	contractBalance, e := eth.BalanceAt(ctx, trusted, nil)
	if e != nil || contractBalance.Cmp(big.NewInt(1)) != 0 {
		t.Fatal("receive did not receive its outer native value", e)
	}
	receiverSlot := crypto.Keccak256Hash(append(common.LeftPadBytes(recipient.Bytes(), 32), make([]byte, 32)...))
	stored, e := eth.StorageAt(ctx, token, receiverSlot, nil)
	if e != nil || new(big.Int).SetBytes(stored).Cmp(big.NewInt(100)) != 0 {
		t.Fatal("token balance not executed or revert modified storage", e, hex.EncodeToString(stored))
	}
	fields = f.nextPolicy(t, ref)
	fields.Rules.EVM[0].TrustedCalls = fields.Rules.EVM[0].TrustedCalls[1:]
	policyResult, e = f.n.management.WritePolicy(ctx, f.policyRequest(t, fields, "actual-evm-revoke-trusted-token", 0), identity.ActionPolicyWrite)
	if e != nil {
		t.Fatal(e)
	}
	deniedApproval("evm-revoked-locked", true)
	active.Wallet.Version = policyResult.WalletVersion
	b = f.body(identity.ActionWalletUnlock, "actual-evm-revoked-unlock", active.Wallet)
	b.InputID = "actual-evm-secret-input-00000000004"
	if _, e = f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); e != nil {
		t.Fatal(e)
	}
	deniedApproval("evm-revoked-approve", false)
	base := crypto.Keccak256Hash(append(common.LeftPadBytes(sender.Bytes(), 32), common.LeftPadBytes([]byte{1}, 32)...))
	allowanceSlot := crypto.Keccak256Hash(append(common.LeftPadBytes(recipient.Bytes(), 32), base.Bytes()...))
	allowance, e := eth.StorageAt(ctx, token, allowanceSlot, nil)
	if e != nil || new(big.Int).SetBytes(allowance).Cmp(big.NewInt(1000000)) != 0 {
		t.Fatal("local trust revocation falsely removed on-chain allowance", e)
	}
}
