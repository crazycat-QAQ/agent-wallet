package evm_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/core/types"
)

func TestEVMChainEvidenceFinalityAndReorgAcrossOperations(t *testing.T) {
	for index := 0; index < 3; index++ {
		for _, mode := range []string{"before-confirmations", "finalized-behind", "reorg"} {
			t.Run(fmt.Sprintf("%d-%s", index, mode), func(t *testing.T) {
				f := newEvidenceFixture(t, index)
				f.mutate = func(m string, p []json.RawMessage, x any) any {
					if m != "eth_getBlockByNumber" {
						return x
					}
					if mode == "finalized-behind" && string(p[0]) == `"finalized"` {
						h := f.headers[99]
						out := sdkMap(h)
						out["hash"] = h.Hash()
						return out
					}
					if mode == "reorg" && string(p[0]) == `"0x64"` && string(p[1]) == "false" {
						h := types.CopyHeader(f.headers[100])
						h.Extra = []byte{1}
						out := sdkMap(h)
						out["hash"] = h.Hash()
						return out
					}
					return x
				}
				v, _ := f.verifier(t, func(s *model.RPCSettings) {
					s.Confirmations = 4
					if mode == "finalized-behind" {
						s.Finality = model.FinalityFinalizedTag
						s.Confirmations = 0
					}
				})
				out, e := v.Verify(context.Background(), queryFor(f))
				want := model.EvidenceConfirming
				if mode == "reorg" {
					want = model.EvidenceUnknown
				}
				if e != nil || out.State != want {
					t.Fatalf("wrong finality %s/%s err=%v", out.State, out.Reason, e)
				}
			})
		}
	}
}

func TestEVMReadOnlyRPCOutputsAreDetachedAndProviderErrorsAreSanitized(t *testing.T) {
	f := newEvidenceFixture(t, 1)
	_, r := f.verifier(t, nil)
	hash := queryFor(f).ExpectedHash
	first, found, e := r.Receipt(context.Background(), hash)
	if e != nil || !found || len(first.Logs) != 1 {
		t.Fatal("fixture receipt", e)
	}
	first.Logs[0].Data[0] ^= 1
	first.Logs[0].Topics[0][0] ^= 1
	again, found, e := r.Receipt(context.Background(), hash)
	if e != nil || !found || reflect.DeepEqual(first, again) {
		t.Fatal("receipt output aliases a prior call", e)
	}
	block, e := r.Block(context.Background(), 100)
	if e != nil {
		t.Fatal(e)
	}
	block.Transactions[0].Nonce = 999
	againBlock, e := r.Block(context.Background(), 100)
	if e != nil || againBlock.Transactions[0].Nonce == 999 {
		t.Fatal("block aliases prior call", e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var q struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(req.Body).Decode(&q)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32000, "message": "CANARY-provider-credential", "data": "CANARY-provider-body"}})
	}))
	defer server.Close()
	s := f.settings(server.URL)
	reader, e := adapter.NewReadOnlyRPC(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	_, e = reader.ChainID(context.Background())
	if e != model.ErrRPCUnavailable || strings.Contains(fmt.Sprintf("%+v", e), "CANARY") {
		t.Fatal("raw provider error leaked", e)
	}
}
