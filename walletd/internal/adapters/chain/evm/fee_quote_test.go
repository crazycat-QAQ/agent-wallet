package evm_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestBaseQuoteUsesActualTransactionAndCompleteOracleWords(t *testing.T) {
	ctx := context.Background()
	input := nativeInput(t)
	input.Source.Scope.Selection.Chain.Reference = "8453"
	f := input.Intent.Fields()
	f.Scope.Selection = input.Source.Scope.Selection
	f.Scope.FeeContract = model.AdditiveEstimateV1
	f.Scope.Units.Native = model.PolicyAssetMetadata{Decimals: 18, Version: 1}
	f.Amount, _ = model.ParseUint256("50000000000000000")
	input.Intent, _ = model.NewEVMNativeTransferIntent(f)
	input.Parameters.Units = f.Scope.Units
	input.Parameters.FeeContract = f.Scope.FeeContract
	input.Parameters.Nonce, _ = model.NewNonce(9)
	input.Parameters.GasLimit = f.Fees.MaxGasLimit
	p, err := (adapter.NativeTransferCodec{}).Canonicalize(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	header := types.Header{Number: big.NewInt(42), Difficulty: big.NewInt(0), BaseFee: big.NewInt(800000000), GasLimit: 30000000}
	hraw, _ := json.Marshal(header)
	var head map[string]any
	json.Unmarshal(hraw, &head)
	head["hash"] = header.Hash()
	l1sel := hex.EncodeToString(crypto.Keccak256([]byte("getL1Fee(bytes)"))[:4])
	opsel := hex.EncodeToString(crypto.Keccak256([]byte("getOperatorFee(uint256)"))[:4])
	for _, missing := range []string{"", "l1", "operator", "tip", "gas"} {
		t.Run("missing-"+missing, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage
					Method string
					Params []json.RawMessage
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("invalid RPC")
					return
				}
				var result any
				switch req.Method {
				case "eth_chainId":
					result = "0x2105"
				case "eth_getBlockByNumber":
					result = head
				case "eth_maxPriorityFeePerGas":
					if missing != "tip" {
						result = "0xbebc200"
					}
				case "eth_estimateGas", "eth_call":
					var call map[string]string
					if len(req.Params) != 2 || string(req.Params[1]) != `"0x2a"` || json.Unmarshal(req.Params[0], &call) != nil {
						t.Error("unanchored call")
						return
					}
					if req.Method == "eth_estimateGas" {
						to, _ := f.To.Hex()
						if call["from"] != input.Source.NormalizedAddress || !strings.EqualFold(call["to"], to) || call["nonce"] != "0x9" || call["value"] != "0xb1a2bc2ec50000" || call["data"] != "0x" {
							t.Error("incorrect simulation inputs", call)
						}
						if missing != "gas" {
							result = "0x5208"
						}
					} else {
						data := strings.TrimPrefix(call["data"], "0x")
						if !strings.EqualFold(call["to"], "0x420000000000000000000000000000000000000F") || len(data) < 8 {
							t.Error("wrong oracle")
							return
						}
						switch data[:8] {
						case l1sel:
							payload, _ := hex.DecodeString(data[8:])
							if len(payload) < 65 {
								t.Error("short getL1Fee argument")
								return
							}
							size := new(big.Int).SetBytes(payload[32:64]).Int64()
							var fields []rlp.RawValue
							if size < 1 || size > int64(len(payload)-64) || payload[64] != 2 || rlp.DecodeBytes(payload[65:64+size], &fields) != nil || len(fields) != 9 {
								t.Error("invalid unsigned envelope")
								return
							}
							if hex.EncodeToString(fields[1]) != "09" || hex.EncodeToString(fields[4]) != "825208" {
								t.Error("quoted different nonce or gas")
							}
							if missing != "l1" {
								result = fmt.Sprintf("0x%064x", 9000000000000)
							}
						case opsel:
							if data[8:] != fmt.Sprintf("%064x", 21000) {
								t.Error("wrong operator fee gas")
							}
							if missing != "operator" {
								result = fmt.Sprintf("0x%064x", 3)
							}
						default:
							t.Error("unapproved oracle method")
						}
					}
				default:
					t.Error("unexpected RPC", req.Method)
				}
				json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": result})
			}))
			defer server.Close()
			net, _ := model.NetworkPreset("8453")
			c, err := adapter.NewReadOnlyRPC(ctx, model.RPCSettings{Selection: f.Scope.Selection, Network: net, Endpoint: server.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: model.FinalityConfirmations, Confirmations: 3})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			q, err := c.EstimateFees(ctx, p, model.BlockReference{Number: 42, Hash: header.Hash()})
			if missing != "" {
				if err == nil || q != (model.FeeQuote{}) {
					t.Fatal("missing component produced quote")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			total, _ := q.TotalFee.Decimal()
			if total != "30000000000003" {
				t.Fatal(total)
			}
		})
	}
}

func TestContractAndTokenQuoteSimulateExactCalldata(t *testing.T) {
	ctx := context.Background()
	pc, _ := canonicalcbor.NewEVMPlanCodec()
	for _, vec := range nativePlanVectors(t) {
		if vec.Name != "erc20" && vec.Name != "trusted" {
			continue
		}
		t.Run(vec.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(vec.CBORHex)
			if err != nil {
				t.Fatal(err)
			}
			original, err := pc.DecodePlan(raw)
			if err != nil {
				t.Fatal(err)
			}
			h, params := original.Header(), original.Parameters()
			h.Binding.Selection.Chain.Reference = "1"
			params.FeeContract = model.ExecutionCapV1
			params.Units.Native = model.PolicyAssetMetadata{Decimals: 18, Version: 1}
			if vec.Name == "erc20" {
				params.Units.Token = model.PolicyAssetMetadata{Decimals: 6, Version: 1}
			}
			p := signaturePlan(t, original, h, params)
			head := &types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), BaseFee: big.NewInt(1), GasLimit: 30000000}
			hraw, _ := json.Marshal(head)
			var block map[string]any
			json.Unmarshal(hraw, &block)
			block["hash"] = head.Hash()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage
					Method string
					Params []json.RawMessage
				}
				json.NewDecoder(r.Body).Decode(&req)
				var result any
				switch req.Method {
				case "eth_chainId", "eth_maxPriorityFeePerGas":
					result = "0x1"
				case "eth_getBlockByNumber":
					result = block
				case "eth_estimateGas":
					var call map[string]string
					if len(req.Params) != 2 || json.Unmarshal(req.Params[0], &call) != nil {
						t.Error("invalid simulation call")
						return
					}
					data, _ := original.Data().Bytes()
					to, _ := original.To().Hex()
					v, _ := original.Value().Bytes32()
					if len(data) == 0 || call["data"] != "0x"+hex.EncodeToString(data) || !strings.EqualFold(call["to"], to) || call["value"] != fmt.Sprintf("0x%x", new(big.Int).SetBytes(v[:])) {
						t.Error("changed contract call")
					}
					result = "0x5208"
				default:
					t.Error("unexpected oracle request", req.Method)
				}
				json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": result})
			}))
			defer server.Close()
			net, _ := model.NetworkPreset("1")
			c, err := adapter.NewReadOnlyRPC(ctx, model.RPCSettings{Selection: h.Binding.Selection, Network: net, Endpoint: server.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: model.FinalityConfirmations, Confirmations: 3})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			q, err := c.EstimateFees(ctx, p, model.BlockReference{Number: 1, Hash: head.Hash()})
			if err != nil || q.ExecutionFee != q.TotalFee {
				t.Fatal(q, err)
			}
		})
	}
}
