//go:build linux || darwin

package sqlite

import (
	"context"
	"encoding/json"
	rpcadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Actual configured HTTP reader -> coordinator -> actual SQLite, using public
// block/nonce fixtures. No live chain, secrets or broadcast calls are involved.
func TestNonceCoordinatorWithConfiguredReadOnlyHTTP(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := nonceAddress(t, s, "nonce-http")
	now := repoVersion().CreatedAt
	header := &types.Header{Number: big.NewInt(42), Difficulty: big.NewInt(0), GasLimit: 30_000_000, Time: 1, BaseFee: big.NewInt(1)}
	encoded, e := json.Marshal(header)
	checkError(t, e, nil)
	var headerObject map[string]any
	checkError(t, json.Unmarshal(encoded, &headerObject), nil)
	headerObject["hash"] = header.Hash()
	var calls, writeCalls atomic.Int64
	var wrongChain atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var q struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			w.WriteHeader(400)
			return
		}
		var result any
		switch q.Method {
		case "eth_chainId":
			result = "0x1"
			if wrongChain.Load() {
				result = "0x2"
			}
		case "eth_getBlockByNumber":
			result = headerObject
		case "eth_getTransactionCount":
			result = "0x7"
			if len(q.Params) == 2 && string(q.Params[1]) == `"pending"` {
				result = "0x9"
			}
		case "eth_getBalance":
			result = "0x0"
		default:
			writeCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "unexpected method"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}))
	defer server.Close()
	settings := evm.RPCSettings{Selection: a.Scope.Selection, Endpoint: server.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 2 * time.Second, MaxResponseBytes: 4096, MaxScanBlocks: 1, MaxBlockTransactions: 1, Finality: evm.FinalityConfirmations, Confirmations: 1}
	reader, e := rpcadapter.NewReadOnlyRPC(context.Background(), settings)
	checkError(t, e, nil)
	defer reader.Close()
	c, e := app.NewEVMNonceCoordinator(s, reader, func() time.Time { return now })
	checkError(t, e, nil)
	q := nonceRequest(a, "http-request")
	p, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	l := reserveNonce(t, s, c, p, 100)
	assertNonce(t, l, 9)
	if l.ObservedBlock.Hash != [32]byte(header.Hash()) || l.ConfirmedNonce != 7 || l.PendingNonce != 9 {
		t.Fatal("actual RPC observation not retained")
	}
	before := calls.Load()
	wrongChain.Store(true)
	replay, e := c.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if reserveNonce(t, s, c, replay, 100) != l || calls.Load() != before {
		t.Fatal("exact retry queried network or allocated again")
	}
	_, e = c.Prepare(context.Background(), nonceRequest(a, "wrong-network"))
	checkError(t, e, evm.ErrRPCChain)
	if writeCalls.Load() != 0 {
		t.Fatal("nonce coordinator called an unexpected/write RPC")
	}
}
