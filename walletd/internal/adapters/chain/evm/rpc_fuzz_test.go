package evm

import (
	"encoding/json"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
	"testing"
)

func FuzzEVMRPCHeaderDecode(f *testing.F) {
	h := &types.Header{Number: big.NewInt(100), Difficulty: big.NewInt(0), GasLimit: 30_000_000, Time: 1000, BaseFee: big.NewInt(1)}
	raw, _ := json.Marshal(h)
	var object map[string]json.RawMessage
	_ = json.Unmarshal(raw, &object)
	object["hash"], _ = json.Marshal(h.Hash())
	raw, _ = json.Marshal(object)
	f.Add(raw)
	f.Add([]byte(`null`))
	f.Add([]byte(`{"number":"0x10000000000000000"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		out, e := decodeHeader(data)
		if e != nil {
			if out.Validate() == nil {
				t.Fatal("partial valid header on error")
			}
			return
		}
		if out.Validate() != nil {
			t.Fatal("invalid accepted header")
		}
		// The decoded number must retain its complete input range and precision.
		var input struct {
			Number string `json:"number"`
		}
		if json.Unmarshal(data, &input) != nil {
			t.Fatal("accepted invalid JSON")
		}
		if len(input.Number) < 3 {
			t.Fatal("accepted missing number")
		}
		n, ok := new(big.Int).SetString(input.Number[2:], 16)
		if !ok || !n.IsUint64() || n.Uint64() != out.Reference.Number {
			t.Fatal("accepted out-of-range/mismatched number")
		}
	})
}
