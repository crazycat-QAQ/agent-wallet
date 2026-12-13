package evm_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

type mainnetSample struct {
	Hash, Before, After, Anchor, Block, FromAddress, To, Nonce, Gas, MaxFee, Tip, Value, Height string
	Calls                                                                                       map[string]json.RawMessage
}

func (s mainnetSample) replay(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage
			Method string
			Params []any
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
			return
		}
		if q.Params == nil {
			q.Params = []any{}
		}
		params, err := json.Marshal(q.Params)
		if err != nil {
			t.Error(err)
			return
		}
		key := q.Method + " " + strings.ToLower(string(params))

		result, ok := s.Calls[key]
		if !ok {
			t.Errorf("uncaptured RPC %s", key)
			http.Error(w, "unknown request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}
}

func TestMainnetReceiptFees(t *testing.T) {
	terms := map[string]model.FeeContract{"1": model.ExecutionCapV1, "56": model.ExecutionCapV1, "8453": model.AdditiveEstimateV1, "42161": model.InclusiveCapV1}
	for chain, term := range terms {
		t.Run(chain, func(t *testing.T) {
			file, err := os.Open("testdata/mainnet-fees/" + chain + ".json.gz")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			gz, err := gzip.NewReader(file)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			var s mainnetSample
			if err = json.NewDecoder(gz).Decode(&s); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(s.replay(t))
			defer server.Close()
			ctx := context.Background()
			template := newEvidenceFixture(t, 0).plan
			h := template.Header()
			h.Binding.Selection.Chain.Reference = chain
			p := template.Parameters()
			p.FeeContract = term
			p.Units.Native = model.PolicyAssetMetadata{Decimals: 18, Version: 1}
			address := func(s string) model.Address {
				v, e := model.ParseCanonicalAddress(strings.ToLower(s))
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			amount := func(s string) model.Uint256 {
				v, e := model.ParseUint256(hexutil.MustDecodeBig(s).String())
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			p.From = address(s.FromAddress)
			p.Nonce, err = model.NewNonce(hexutil.MustDecodeUint64(s.Nonce))
			if err != nil {
				t.Fatal(err)
			}
			p.GasLimit, err = model.NewGasLimit(hexutil.MustDecodeUint64(s.Gas))
			if err != nil {
				t.Fatal(err)
			}
			p.MaxFeePerGas, p.MaxPriorityFeePerGas = amount(s.MaxFee), amount(s.Tip)
			plan, err := model.NewNativeTransferPlan(h, p, model.NativeTransferPlanFields{To: address(s.To), Amount: amount(s.Value)})
			if err != nil {
				t.Fatal(err)
			}
			net, _ := model.NetworkPreset(chain)
			cfg := model.RPCSettings{Selection: h.Binding.Selection, Network: net, Endpoint: server.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 5 * time.Second, MaxResponseBytes: 2 << 20, MaxScanBlocks: 8, MaxBlockTransactions: 4096, Finality: model.FinalityFinalizedTag}
			client, err := adapter.NewReadOnlyRPC(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			verifier, err := adapter.NewEvidenceVerifier(client, cfg)
			if err != nil {
				t.Fatal(err)
			}
			q := model.EvidenceQuery{Plan: plan, ExpectedHash: model.NewTransactionHash(common.HexToHash(s.Hash)), ObservationStart: hexutil.MustDecodeUint64(s.Height)}
			evidence, err := verifier.Verify(ctx, q)
			if err != nil || evidence.State != model.EvidenceFinalizedSuccess || evidence.Relation != model.RelationOriginal {
				t.Fatalf("verification: %s/%s %v", evidence.State, evidence.Reason, err)
			}
			final, err := quota.FinalEvidence(q, evidence)
			if err != nil {
				t.Fatal(err)
			}
			// Independent expected debit from the sender's balances at the two block boundaries.
			paid := new(big.Int).Sub(hexutil.MustDecodeBig(s.Before), hexutil.MustDecodeBig(s.After))
			paid.Sub(paid, hexutil.MustDecodeBig(s.Value))
			got, _ := final.ActualGas.Decimal()
			if got != paid.String() || final.FinalityAnchor.Hash != common.HexToHash(s.Anchor) || final.ReceiptBlock.Hash != common.HexToHash(s.Block) || final.TransactionHash != common.HexToHash(s.Hash) || final.OuterValueSpent != plan.Value() {
				t.Fatalf("wrong receipt allocation: paid %s, ledger %s", paid, got)
			}
			// Historical signed fields keep the original hard cap, even though
			// the inclusion evidence must account for every charged component.
			if chain == "8453" || chain == "42161" {
				p.FeeContract = ""
				p.Units = model.AssetUnits{}
				q.Plan, err = model.NewNativeTransferPlan(h, p, model.NativeTransferPlanFields{To: plan.To(), Amount: plan.Value()})
				if err != nil {
					t.Fatal(err)
				}
				if net.CheckNewContract(h.Binding.Selection, "") == nil {
					t.Fatal("legacy rollup admission reopened")
				}
				legacy, e := verifier.Verify(ctx, q)
				if e != nil {
					t.Fatal(e)
				}
				settled, e := quota.FinalEvidence(q, legacy)
				if e != nil || !settled.ValidFees() || settled.FeeContract != "" || settled.ActualGas != final.ActualGas || settled.Fees != final.Fees {
					t.Fatal("old settlement changed terms or lost fees", e)
				}
			}

		})
	}
}
