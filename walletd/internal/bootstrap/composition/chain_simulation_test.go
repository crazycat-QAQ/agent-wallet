//go:build linux || darwin

package composition

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
)

type apiChain struct {
	// Optional test RPC failure after the recovery cancellation crossed its real Gate.
	cancelGateCommitted   func() bool
	mu                    sync.Mutex
	transaction           *types.Transaction
	transactions          []*types.Transaction
	fork                  bool
	l1Fee                 int64
	phase                 int
	revert, contradiction bool
	header                *types.Header
}

func (s *apiChain) submit(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tx types.Transaction
	if e := tx.UnmarshalBinary(raw); e != nil {
		return e
	}
	for _, old := range s.transactions {
		if old.Hash() == tx.Hash() {
			return nil
		}
	}
	s.transactions = append(s.transactions, &tx)
	return nil
}
func (s *apiChain) set(tx *types.Transaction, phase int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transaction = tx
	s.phase = phase
}
func chainMap(v any) map[string]any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}
func (s *apiChain) canonicalTransactions() []*types.Transaction {
	out := []*types.Transaction{}
	for _, tx := range s.transactions {
		if s.transaction != nil && tx.Nonce() == s.transaction.Nonce() && tx.Hash() != s.transaction.Hash() {
			continue
		}
		out = append(out, tx)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Nonce() < out[j].Nonce() })
	return out
}
func (s *apiChain) transactionIndex() uint {
	for i, tx := range s.canonicalTransactions() {
		if s.transaction != nil && tx.Hash() == s.transaction.Hash() {
			return uint(i)
		}
	}
	return 0
}
func (s *apiChain) block(number uint64) *types.Header {
	h := types.CopyHeader(s.header)
	for n := uint64(43); n <= number; n++ {
		parent := h.Hash()
		h = types.CopyHeader(s.header)
		h.Number = new(big.Int).SetUint64(n)
		h.ParentHash = parent
		if s.fork && n == 43 {
			h.Extra = []byte{7}
		}
		if n == 43 && s.phase >= 2 {
			for _, tx := range s.canonicalTransactions() {
				h.GasUsed += simulatedGas(tx)
			}
		}
	}
	if number == 43 && s.contradiction {
		h.Extra = []byte{1}
	}
	return h
}
func (s *apiChain) reply(method string, params []json.RawMessage) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := s.transaction
	switch method {
	case "eth_getBalance":
		if s.cancelGateCommitted != nil && s.cancelGateCommitted() {
			return "0x0", true
		}
		return nil, false
	case "eth_getBlockByNumber":
		number := uint64(42)
		if len(params) > 0 {
			switch string(params[0]) {
			case `"0x2b"`:
				number = 43
			case `"0x2c"`:
				number = 44
			case `"0x2d"`:
				number = 45
			case `"latest"`:
				if s.phase >= 4 {
					number = 45
				} else if s.phase >= 3 {
					number = 44
				} else if s.phase >= 2 {
					number = 43
				}
			}
		}
		h := s.block(number)
		m := chainMap(h)
		m["hash"] = h.Hash()
		if len(params) > 1 && string(params[1]) == "true" {
			m["transactions"] = []any{}
			if number == 43 && s.phase >= 2 {
				xs := []any{}
				for _, x := range s.canonicalTransactions() {
					xs = append(xs, chainMap(x))
				}
				m["transactions"] = xs
			}
		}
		return m, true
	case "eth_getTransactionCount":
		if len(params) > 1 && string(params[1]) == `"pending"` {
			if tx != nil && s.phase >= 1 {
				value := tx.Nonce() + 1
				for _, v := range s.canonicalTransactions() {
					if v.Nonce()+1 > value {
						value = v.Nonce() + 1
					}
				}
				return fmt.Sprintf("0x%x", value), true
			}
			return "0x9", true
		}
		if len(params) > 1 && string(params[1]) != `"0x2a"` && s.phase >= 2 && tx != nil {
			value := tx.Nonce() + 1
			for _, v := range s.canonicalTransactions() {
				if v.Nonce()+1 > value {
					value = v.Nonce() + 1
				}
			}
			return fmt.Sprintf("0x%x", value), true
		}
		return "0x9", true
	case "eth_getTransactionByHash":
		if tx == nil || len(params) == 0 || string(params[0]) != `"`+tx.Hash().Hex()+`"` {
			return nil, true
		}
		m := chainMap(tx)
		m["blockHash"] = nil
		m["blockNumber"] = nil
		m["transactionIndex"] = nil
		if s.phase >= 2 {
			m["blockHash"] = s.block(43).Hash()
			m["blockNumber"] = "0x2b"
			m["transactionIndex"] = fmt.Sprintf("0x%x", s.transactionIndex())
		}
		return m, true
	case "eth_getTransactionReceipt":
		if tx == nil || s.phase < 2 {
			return nil, true
		}
		status := uint64(1)
		if s.revert {
			status = 0
		}
		logs := []*types.Log{}
		index := uint(s.transactionIndex())
		hash := s.block(43).Hash()
		if status == 1 && len(tx.Data()) == 68 {
			sender, e := types.Sender(types.NewLondonSigner(big.NewInt(1)), tx)
			if e != nil {
				return nil, true
			}
			recipient := common.BytesToAddress(tx.Data()[16:36])
			logs = append(logs, &types.Log{Address: *tx.To(), Topics: []common.Hash{crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)")), common.BytesToHash(sender.Bytes()), common.BytesToHash(recipient.Bytes())}, Data: append([]byte{}, tx.Data()[36:68]...), BlockNumber: 43, TxHash: tx.Hash(), TxIndex: index, BlockHash: hash, Index: 0})
		}
		receipt := &types.Receipt{Type: 2, Status: status, CumulativeGasUsed: simulatedGas(tx), Logs: logs, TxHash: tx.Hash(), GasUsed: simulatedGas(tx), EffectiveGasPrice: new(big.Int).Add(s.header.BaseFee, tx.GasTipCap()), BlockHash: hash, BlockNumber: big.NewInt(43), TransactionIndex: index}
		out := chainMap(receipt)
		if s.l1Fee > 0 {
			out["l1Fee"] = fmt.Sprintf("0x%x", s.l1Fee)
		}
		return out, true
	}
	return nil, false
}

func simulatedGas(tx *types.Transaction) uint64 {
	if len(tx.Data()) == 68 {
		return 50000
	}
	if len(tx.Data()) > 0 {
		return 25000
	}
	return 21000
}

// Only the external test client can broadcast. Both walletd nodes have
// read-only RPC adapters, so an accidental send from either fails this fixture.
func (s *apiChain) acceptBroadcast(w http.ResponseWriter, r *http.Request, id json.RawMessage, params []json.RawMessage) {
	var encoded string
	if r.Header.Get("X-Test-Client") != "true" || len(params) != 1 || json.Unmarshal(params[0], &encoded) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	raw, e := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
	if e != nil || s.submit(raw) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var tx types.Transaction
	if e = tx.UnmarshalBinary(raw); e != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": tx.Hash().Hex()})
}
