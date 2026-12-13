package evm_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Deterministic local HTTP JSON-RPC fixture. Its transactions come from the
// existing independent ethers corpus; replacement signing uses public test keys.
type evidenceFixture struct {
	plan           model.TransactionPlan
	tx             *types.Transaction
	otherTx        *types.Transaction
	head           uint64
	confirmedNonce uint64
	pending        bool
	missingReceipt bool
	missingTx      bool
	status         uint64
	logs           []*types.Log
	blocks         map[uint64][]*types.Transaction
	headers        map[uint64]*types.Header
	mutate         func(string, []json.RawMessage, any) any
	requests       atomic.Uint64
}

func newEvidenceFixture(t testing.TB, index int) *evidenceFixture {
	t.Helper()
	v := interopVectors(t)[index]
	q := interopInput(t, v)
	p, e := q.prepare(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	raw, e := hex.DecodeString(v.Expected.RawSignedTransaction[2:])
	if e != nil {
		t.Fatal(e)
	}
	var tx types.Transaction
	if tx.UnmarshalBinary(raw) != nil {
		t.Fatal("bad external tx")
	}
	f := &evidenceFixture{plan: p, tx: &tx, head: 102, confirmedNonce: tx.Nonce() + 1, status: 1, blocks: map[uint64][]*types.Transaction{100: {&tx}}, headers: make(map[uint64]*types.Header)}
	for n := uint64(99); n <= 102; n++ {
		h := &types.Header{Number: new(big.Int).SetUint64(n), Difficulty: big.NewInt(0), GasLimit: 30_000_000, GasUsed: tx.Gas(), Time: 1000 + n, BaseFee: big.NewInt(1), TxHash: types.EmptyTxsHash, UncleHash: types.EmptyUncleHash, ReceiptHash: types.EmptyReceiptsHash}
		if n > 99 {
			h.ParentHash = f.headers[n-1].Hash()
		}
		f.headers[n] = h
	}
	if p.OperationKind() == model.ERC20Transfer {
		fields, _ := p.ERC20Transfer()
		from, _ := p.Parameters().From.Bytes20()
		to, _ := fields.Recipient.Bytes20()
		amount, _ := fields.Amount.Bytes32()
		token, _ := fields.TokenContract.Bytes20()
		f.logs = []*types.Log{{Address: common.Address(token), Topics: []common.Hash{crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)")), common.BytesToHash(from[:]), common.BytesToHash(to[:])}, Data: append([]byte(nil), amount[:]...), BlockNumber: 100, BlockHash: f.headers[100].Hash(), TxHash: tx.Hash()}}
	}
	return f
}
func (f *evidenceFixture) settings(url string) model.RPCSettings {
	return model.RPCSettings{Selection: f.plan.Header().Binding.Selection, Endpoint: url, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 8, MaxBlockTransactions: 32, Finality: model.FinalityConfirmations, Confirmations: 3}
}
func sdkMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}
func (f *evidenceFixture) transaction(tx *types.Transaction, pending bool) map[string]any {
	m := sdkMap(tx)
	m["from"] = "0x1111111111111111111111111111111111111111" // Must recover the signed sender, never trust this field.
	if pending {
		m["blockHash"] = nil
		m["blockNumber"] = nil
	} else {
		m["blockHash"] = f.headers[100].Hash()
		m["blockNumber"] = "0x64"
	}
	return m
}
func (f *evidenceFixture) result(method string, params []json.RawMessage) any {
	text := func(index int) string { var s string; _ = json.Unmarshal(params[index], &s); return s }
	switch method {
	case "eth_chainId":
		id, _ := new(big.Int).SetString(f.plan.Header().Binding.Selection.Chain.Reference, 10)
		return hexutil.EncodeBig(id)
	case "eth_getTransactionCount":
		if text(1) == "pending" {
			return hexutil.EncodeUint64(f.confirmedNonce)
		}
		return hexutil.EncodeUint64(f.confirmedNonce)
	case "eth_getBalance":
		return "0xde0b6b3a7640000"
	case "eth_getBlockByNumber":
		tag := text(0)
		n := f.head
		if tag != "latest" && tag != "finalized" {
			n, _ = strconv.ParseUint(tag[2:], 16, 64)
		}
		h := f.headers[n]
		if h == nil {
			return nil
		}
		m := sdkMap(h)
		m["hash"] = h.Hash()
		var full bool
		_ = json.Unmarshal(params[1], &full)
		if full {
			txs := make([]any, 0, len(f.blocks[n]))
			for _, tx := range f.blocks[n] {
				txs = append(txs, f.transaction(tx, false))
			}
			m["transactions"] = txs
		}
		return m
	case "eth_getTransactionByHash":
		if !f.missingTx && text(0) == f.tx.Hash().Hex() {
			return f.transaction(f.tx, f.pending)
		}
		if f.otherTx != nil && text(0) == f.otherTx.Hash().Hex() {
			return f.transaction(f.otherTx, true)
		}
		return nil
	case "eth_getTransactionReceipt":
		if f.missingReceipt || text(0) != f.tx.Hash().Hex() {
			return nil
		}
		price := new(big.Int).Add(big.NewInt(1), f.tx.GasTipCap())
		if price.Cmp(f.tx.GasFeeCap()) > 0 {
			price = f.tx.GasFeeCap()
		}
		logs := f.logs
		if logs == nil {
			logs = []*types.Log{}
		}
		return sdkMap(&types.Receipt{Type: 2, Status: f.status, CumulativeGasUsed: 21000, GasUsed: 21000, EffectiveGasPrice: price, TxHash: f.tx.Hash(), BlockHash: f.headers[100].Hash(), BlockNumber: big.NewInt(100), Logs: logs})
	}
	return nil
}
func (f *evidenceFixture) handler(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad fixture request", 400)
		return
	}
	result := f.result(req.Method, req.Params)
	if f.mutate != nil {
		result = f.mutate(req.Method, req.Params, result)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}
func (f *evidenceFixture) verifier(t testing.TB, change func(*model.RPCSettings)) (*adapter.EvidenceVerifier, *adapter.ReadOnlyRPCClient) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(server.Close)
	s := f.settings(server.URL)
	if change != nil {
		change(&s)
	}
	r, e := adapter.NewReadOnlyRPC(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.Close)
	v, e := adapter.NewEvidenceVerifier(r, s)
	if e != nil {
		t.Fatal(e)
	}
	return v, r
}
func queryFor(f *evidenceFixture) model.EvidenceQuery {
	return model.EvidenceQuery{Plan: f.plan, ExpectedHash: model.NewTransactionHash([32]byte(f.tx.Hash())), ObservationStart: 100}
}
func requireUnknown(t testing.TB, v *adapter.EvidenceVerifier, q model.EvidenceQuery, reason model.EvidenceReason) {
	t.Helper()
	out, e := v.Verify(context.Background(), q)
	if e != nil || out.State != model.EvidenceUnknown || out.Reason != reason {
		t.Fatalf("expected unknown/%s got %s/%s err %v", reason, out.State, out.Reason, e)
	}
}

func TestEVMChainEvidenceThreeOperationsSuccessAndRevert(t *testing.T) {
	for index := 0; index < 3; index++ {
		for _, revert := range []bool{false, true} {
			t.Run(fmt.Sprintf("branch-%d-revert-%t", index, revert), func(t *testing.T) {
				f := newEvidenceFixture(t, index)
				if !revert {
					_, plan, _, _, _, payload := interopPipeline(t, interopVectors(t)[index])
					if !plan.Equal(f.plan) || payload.ExpectedTxHash() != model.NewTransactionHash([32]byte(f.tx.Hash())) {
						t.Fatal("evidence fixture differs from the complete independent signing pipeline")
					}
				}
				if revert {
					f.status = 0
					f.logs = nil
				}
				v, r := f.verifier(t, nil)
				out, e := v.Verify(context.Background(), queryFor(f))
				want := model.EvidenceFinalizedSuccess
				if revert {
					want = model.EvidenceFinalizedRevert
				}
				if e != nil || out.State != want || out.Relation != model.RelationOriginal || out.Confirmations != 3 || out.Receipt.Hash != model.NewTransactionHash([32]byte(f.tx.Hash())) || !out.Query.Plan.Equal(f.plan) {
					t.Fatalf("wrong execution %s/%s err=%v", out.State, out.Reason, e)
				}
				cost, _ := out.GasCost.Decimal()
				price := new(big.Int).Add(big.NewInt(1), f.tx.GasTipCap())
				if cost != new(big.Int).Mul(price, big.NewInt(21000)).String() {
					t.Fatal("incorrect actual gas")
				}
				if revert && !out.OuterValueSpent.IsZero() || !revert && out.OuterValueSpent != f.plan.Value() {
					t.Fatal("incorrect outer value")
				}
				if out.TokenTransferProven != (index == 1 && !revert) {
					t.Fatal("invented/missing token evidence")
				}
				account, e := r.Account(context.Background(), f.plan.Parameters().From, 102)
				if e != nil || account.At.Number != 102 || account.ConfirmedNonce != f.tx.Nonce()+1 {
					t.Fatal("account read", e)
				}
			})
		}
	}
}
func TestEVMChainEvidenceMissingPendingConfirmingAndFinalizedTag(t *testing.T) {
	for _, name := range []string{"missing-receipt", "pending", "confirming", "finalized-tag", "unavailable-finalized", "missing-token-event", "changed-token-amount", "trusted-no-token-claim"} {
		t.Run(name, func(t *testing.T) {
			index := 0
			if strings.Contains(name, "token") {
				index = 1
			}
			if name == "trusted-no-token-claim" {
				index = 2
			}
			f := newEvidenceFixture(t, index)
			want := model.EvidenceFinalizedSuccess
			reason := model.EvidenceReason("")
			switch name {
			case "missing-receipt":
				f.missingReceipt = true
				want = model.EvidenceUnknown
				reason = model.ReasonMissingReceipt
			case "pending":
				f.pending = true
				f.confirmedNonce = f.tx.Nonce()
				want = model.EvidencePending
			case "confirming":
				want = model.EvidenceConfirming
			case "unavailable-finalized":
				want = model.EvidenceUnknown
				reason = model.ReasonInconsistent
				f.mutate = func(m string, p []json.RawMessage, x any) any {
					if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
						return nil
					}
					return x
				}
			case "missing-token-event":
				f.logs = nil
				want = model.EvidenceUnknown
				reason = model.ReasonTokenUnproven
			case "changed-token-amount":
				f.logs[0].Data[31] ^= 1
				want = model.EvidenceUnknown
				reason = model.ReasonTokenUnproven
			}
			v, _ := f.verifier(t, func(s *model.RPCSettings) {
				if name == "confirming" {
					s.Confirmations = 4
				}
				if strings.Contains(name, "finalized") {
					s.Finality = model.FinalityFinalizedTag
					s.Confirmations = 0
				}
			})
			out, e := v.Verify(context.Background(), queryFor(f))
			if e != nil || out.State != want || out.Reason != reason {
				t.Fatalf("unexpected %s/%s err=%v", out.State, out.Reason, e)
			}
			if index == 2 && out.TokenTransferProven {
				t.Fatal("custom call inferred token/allowance business success")
			}
		})
	}
}

func replaceEvidenceTransaction(t testing.TB, f *evidenceFixture, cancel bool) {
	t.Helper()
	old := f.tx
	to := *old.To()
	value := old.Value()
	data := old.Data()
	if cancel {
		b, _ := f.plan.Parameters().From.Bytes20()
		to = common.Address(b)
		value = big.NewInt(0)
		data = nil
	}
	key, e := crypto.HexToECDSA(interopVectors(t)[0].Expected.PrivateKey[2:])
	if e != nil {
		t.Fatal(e)
	}
	tx, e := types.SignNewTx(key, types.NewLondonSigner(old.ChainId()), &types.DynamicFeeTx{ChainID: old.ChainId(), Nonce: old.Nonce(), Gas: old.Gas(), GasFeeCap: new(big.Int).Add(old.GasFeeCap(), big.NewInt(1)), GasTipCap: old.GasTipCap(), To: &to, Value: value, Data: data})
	if e != nil {
		t.Fatal(e)
	}
	f.tx = tx
	f.blocks[100] = []*types.Transaction{tx}
}
func TestEVMChainEvidenceFindsActualNonceConsumerAndNeverGuessesZeroSpend(t *testing.T) {
	for _, name := range []string{"unknown-hash-original", "cancel", "replacement", "pending-original-replaced", "scan-limit", "late-start", "only-larger-nonce", "legacy-consumer"} {
		t.Run(name, func(t *testing.T) {
			f := newEvidenceFixture(t, 0)
			query := queryFor(f)
			query.ExpectedHash = model.TransactionHash{}
			want := model.EvidenceFinalizedSuccess
			relation := model.RelationOriginal
			reason := model.EvidenceReason("")
			switch name {
			case "cancel", "replacement", "pending-original-replaced":
				original := f.tx
				replaceEvidenceTransaction(t, f, name == "cancel")
				relation = model.RelationReplacement
				if name == "cancel" {
					relation = model.RelationCancel
				}
				if name == "pending-original-replaced" {
					f.otherTx = original
					query.ExpectedHash = model.NewTransactionHash([32]byte(original.Hash()))
				}
			case "scan-limit":
				f.blocks[100] = nil
				f.blocks[102] = []*types.Transaction{f.tx}
				want = model.EvidenceUnknown
				reason = model.ReasonIncompleteRange
			case "late-start":
				query.ObservationStart = 101
				want = model.EvidenceUnknown
				reason = model.ReasonIncompleteRange
			case "only-larger-nonce":
				f.blocks[100] = nil
				want = model.EvidenceUnknown
				reason = model.ReasonIncompleteRange
			case "legacy-consumer":
				key, _ := crypto.HexToECDSA(interopVectors(t)[0].Expected.PrivateKey[2:])
				to := *f.tx.To()
				tx, e := types.SignNewTx(key, types.NewEIP155Signer(f.tx.ChainId()), &types.LegacyTx{Nonce: f.tx.Nonce(), Gas: 21000, GasPrice: big.NewInt(3), To: &to, Value: big.NewInt(0)})
				if e != nil {
					t.Fatal(e)
				}
				f.blocks[100] = []*types.Transaction{tx}
				want = model.EvidenceUnknown
				reason = model.ReasonUnsupported
			}
			v, _ := f.verifier(t, func(s *model.RPCSettings) {
				if name == "scan-limit" {
					s.MaxScanBlocks = 1
				}
			})
			out, e := v.Verify(context.Background(), query)
			if e != nil || out.State != want || out.Reason != reason {
				t.Fatalf("wrong nonce outcome %s/%s err=%v", out.State, out.Reason, e)
			}
			if want == model.EvidenceFinalizedSuccess && out.Relation != relation {
				t.Fatal("wrong actual relation", out.Relation)
			}
			if want == model.EvidenceUnknown && (out.OuterValueSpent.Validate() == nil || out.GasCost.Validate() == nil) {
				t.Fatal("incomplete nonce evidence guessed amounts")
			}
		})
	}
}
func TestEVMChainEvidenceRejectsInconsistentRPCAndReorg(t *testing.T) {
	for _, name := range []string{"chain-id", "tx-hash", "tx-sender", "receipt-hash", "receipt-block", "receipt-index", "receipt-gas", "receipt-price", "receipt-status", "receipt-log-removed", "reorg", "block-number", "receipt-missing-price", "receipt-missing-status", "receipt-missing-index", "receipt-type-overflow", "block-transaction-limit"} {
		t.Run(name, func(t *testing.T) {
			f := newEvidenceFixture(t, 0)
			var numbered atomic.Uint64
			f.mutate = func(method string, params []json.RawMessage, x any) any {
				if name == "chain-id" && method == "eth_chainId" {
					return "0x2"
				}
				m, ok := x.(map[string]any)
				if !ok {
					return x
				}
				if method == "eth_getTransactionByHash" {
					if name == "tx-hash" {
						m["hash"] = common.Hash{1}
					}
					if name == "tx-sender" {
						m["nonce"] = "0x99"
					}
				}
				if method == "eth_getTransactionReceipt" {
					switch name {
					case "receipt-hash":
						m["transactionHash"] = common.Hash{1}
					case "receipt-block":
						m["blockHash"] = common.Hash{1}
					case "receipt-index":
						m["transactionIndex"] = "0x9"
					case "receipt-gas":
						m["gasUsed"] = "0xfffffff"
					case "receipt-price":
						m["effectiveGasPrice"] = "0x0"
					case "receipt-status":
						m["status"] = "0x2"
					case "receipt-missing-price":
						delete(m, "effectiveGasPrice")
					case "receipt-missing-status":
						delete(m, "status")
					case "receipt-missing-index":
						delete(m, "transactionIndex")
					case "receipt-type-overflow":
						m["type"] = "0x102"
					case "receipt-log-removed":
						m["logs"] = []*types.Log{{Removed: true, BlockNumber: 100, BlockHash: f.headers[100].Hash(), TxHash: f.tx.Hash()}}
					}
				}
				if method == "eth_getBlockByNumber" {
					if name == "block-number" {
						m["number"] = "0x63"
					}
					if name == "reorg" && string(params[0]) == `"0x64"` && string(params[1]) == "false" && numbered.Add(1) >= 1 {
						h := types.CopyHeader(f.headers[100])
						h.Extra = []byte{1}
						m = sdkMap(h)
						m["hash"] = h.Hash()
						return m
					}
					if name == "block-transaction-limit" && string(params[1]) == "true" {
						m["transactions"] = []any{f.transaction(f.tx, false), f.transaction(f.tx, false)}
					}
				}
				return m
			}
			v, _ := f.verifier(t, func(s *model.RPCSettings) {
				if name == "block-transaction-limit" {
					s.MaxBlockTransactions = 1
				}
			})
			want := model.ReasonInconsistent
			if name == "block-transaction-limit" {
				want = model.ReasonIncompleteRange
			}
			requireUnknown(t, v, queryFor(f), want)
		})
	}
}
func TestEVMChainEvidenceCallerCancellationAndScope(t *testing.T) {
	f := newEvidenceFixture(t, 0)
	v, _ := f.verifier(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, e := v.Verify(ctx, queryFor(f))
	if !errors.Is(e, context.Canceled) || !reflect.ValueOf(out).IsZero() || f.requests.Load() != 0 {
		t.Fatal("canceled work published/query sent", e)
	}
	q := queryFor(f)
	header := q.Plan.Header()
	header.Binding.Selection.Chain.Reference = "2"
	fields, _ := q.Plan.NativeTransfer()
	q.Plan, _ = model.NewNativeTransferPlan(header, q.Plan.Parameters(), fields)
	out, e = v.Verify(context.Background(), q)
	if e == nil || !reflect.ValueOf(out).IsZero() || f.requests.Load() != 0 {
		t.Fatal("cross-chain query escaped")
	}
}
