package quota

import (
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"math/big"
	"testing"
)

func FuzzQuotaExactArithmetic(f *testing.F) {
	f.Add([]byte{255}, []byte{1})
	f.Add(make([]byte, 32), make([]byte, 32))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if len(a) > 32 || len(b) > 32 {
			return
		}
		var aa, bb [32]byte
		copy(aa[32-len(a):], a)
		copy(bb[32-len(b):], b)
		x, y := evm.Uint256FromBytes(aa), evm.Uint256FromBytes(bb)
		want := new(big.Int).Add(new(big.Int).SetBytes(a), new(big.Int).SetBytes(b))
		got, e := Add(x, y)
		if want.BitLen() > 256 {
			if e != Unavailable {
				t.Fatal("overflow")
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := got.Bytes32()
		if new(big.Int).SetBytes(raw[:]).Cmp(want) != 0 {
			t.Fatal("sum")
		}
		rem := Remaining(got, x)
		if rem != y {
			t.Fatal("subtraction")
		}
	})
}
