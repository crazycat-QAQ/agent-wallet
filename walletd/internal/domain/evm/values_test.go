package evm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

const max256 = "115792089237316195423570985008687907853269984665640564039457584007913129639935"

func amount(t testing.TB, s string) evm.Uint256 {
	t.Helper()
	value, err := evm.ParseUint256(s)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func gas(t testing.TB, value uint64) evm.GasLimit {
	t.Helper()
	result, err := evm.NewGasLimit(value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestUint256ExactBoundariesAndCanonicalEncoding(t *testing.T) {
	for _, input := range []string{"0", "1", "9007199254740993", max256} {
		n := amount(t, input)
		text, err := n.Decimal()
		if err != nil || text != input {
			t.Fatal("decimal lost precision")
		}
		encoded, err := json.Marshal(n)
		if err != nil || string(encoded) != `"`+input+`"` {
			t.Fatal("not exact JSON string")
		}
		var decoded evm.Uint256
		if json.Unmarshal(encoded, &decoded) != nil || decoded != n {
			t.Fatal("scalar did not round trip")
		}
		data, _ := n.Bytes32()
		data[0] ^= 1
		if copy, _ := n.Bytes32(); copy == data {
			t.Fatal("value was borrowed")
		}
	}
	for _, input := range []string{"", "00", "01", "+1", "-1", "1.0", "1e3", "0x01", " 1", "1\n", "１", strings.Repeat("9", 79), new(big.Int).Lsh(big.NewInt(1), 256).String()} {
		got, err := evm.ParseUint256(input)
		if err != domaincore.ErrInvalidArgument || got.Validate() == nil {
			t.Fatal("invalid uint accepted")
		}
	}
	if (evm.Uint256{}).Validate() == nil || (evm.Uint256{}).IsZero() || !amount(t, "0").IsZero() {
		t.Fatal("missing and explicit zero conflated")
	}
}

func TestScalarJSONRejectsAliasesAndClearsPriorValue(t *testing.T) {
	for _, raw := range []string{`null`, `1`, `1.1`, `true`, `{}`, `[]`, `"01"`, `"\u0031"`, `"1\n"`, `"` + strings.Repeat("1", 79) + `"`, ` "1"`} {
		n := amount(t, "42")
		if n.UnmarshalJSON([]byte(raw)) != domaincore.ErrInvalidMessageEncoding || n.Validate() == nil {
			t.Fatal("bad encoding preserved prior uint")
		}
	}
	if encoded, err := json.Marshal(evm.Uint256{}); err == nil || encoded != nil {
		t.Fatal("missing uint serialized")
	}
	var nilUint *evm.Uint256
	if nilUint.UnmarshalJSON([]byte(`"1"`)) == nil || nilUint.UnmarshalText([]byte("1")) == nil {
		t.Fatal("nil scalar accepted")
	}
}

func TestGasLimitUint64AndJSONBounds(t *testing.T) {
	for _, s := range []string{"1", "21000", "18446744073709551615"} {
		n, err := evm.ParseGasLimit(s)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(n)
		if string(b) != `"`+s+`"` {
			t.Fatal("gas encoding")
		}
		var copy evm.GasLimit
		if json.Unmarshal(b, &copy) != nil || n != copy {
			t.Fatal("gas precision lost")
		}
	}
	for _, s := range []string{"0", "-1", "01", "1e4", "18446744073709551616", strings.Repeat("9", 21)} {
		if n, err := evm.ParseGasLimit(s); err != domaincore.ErrInvalidArgument || n.Validate() == nil {
			t.Fatal("bad gas accepted")
		}
	}
	for _, raw := range []string{`null`, `21000`, `"0"`, `"\u0031"`, `"1e4"`} {
		n := gas(t, 21000)
		if n.UnmarshalJSON([]byte(raw)) == nil || n.Validate() == nil {
			t.Fatal("stale gas survived error")
		}
	}
}

func TestAddressCanonicalFixedWidthAndZero(t *testing.T) {
	for _, text := range []string{"0x0000000000000000000000000000000000000000", "0xde709f2102306220921060314715629080e2fb77"} {
		a, err := evm.ParseCanonicalAddress(text)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(a)
		if string(b) != `"`+text+`"` {
			t.Fatal("address encoding changed")
		}
		var decoded evm.Address
		if json.Unmarshal(b, &decoded) != nil || a != decoded {
			t.Fatal("address round trip")
		}
		value, _ := a.Bytes20()
		value[0] ^= 1
		if same, _ := a.Bytes20(); same == value {
			t.Fatal("address alias")
		}
	}
	for _, text := range []string{"", "0x1", "0X0000000000000000000000000000000000000000", "0xDE709F2102306220921060314715629080E2FB77", "0x" + strings.Repeat("0", 41), "0x" + strings.Repeat("g", 40)} {
		if a, err := evm.ParseCanonicalAddress(text); err == nil || a.Validate() == nil {
			t.Fatal("bad canonical address accepted")
		}
	}
	a := evm.NewAddress([20]byte{1})
	if a.UnmarshalJSON([]byte(`null`)) == nil || a.Validate() == nil {
		t.Fatal("stale address survived")
	}
}

func TestCalldataBoundsOwnershipAndRedaction(t *testing.T) {
	for _, size := range []int{0, 1, 3, 4, evm.MaxCalldataBytes} {
		source := bytes.Repeat([]byte{0xab}, size)
		d, err := evm.NewCalldata(source)
		if err != nil || d.Len() != size {
			t.Fatal("valid calldata rejected")
		}
		if size > 0 {
			source[0] = 1
		}
		got, _ := d.Bytes()
		if size > 0 && got[0] != 0xab {
			t.Fatal("borrowed caller calldata")
		}
		if size > 0 {
			got[0] = 2
		}
		owned, _ := d.Bytes()
		if size > 0 && owned[0] != 0xab {
			t.Fatal("getter exposed buffer")
		}
		encoded, _ := json.Marshal(d)
		var copy evm.Calldata
		if json.Unmarshal(encoded, &copy) != nil {
			t.Fatal("calldata round trip")
		}
		copyBytes, _ := copy.Bytes()
		if !bytes.Equal(owned, copyBytes) {
			t.Fatal("calldata changed")
		}
	}
	for _, s := range []string{"", "0X00", "0x0", "0xAB", "0xgg", "0x00 ", "0x" + strings.Repeat("00", evm.MaxCalldataBytes+1)} {
		if d, err := evm.ParseCalldata(s); err == nil || d.Validate() == nil {
			t.Fatal("bad calldata accepted")
		}
	}
	if _, err := evm.NewCalldata(make([]byte, evm.MaxCalldataBytes+1)); err == nil {
		t.Fatal("oversize bytes accepted")
	}
	d, _ := evm.ParseCalldata("0xdeadbeef")
	for _, pattern := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		if strings.Contains(fmt.Sprintf(pattern, d), "deadbeef") {
			t.Fatal("calldata leaked in format")
		}
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("test", "data", d)
	if strings.Contains(log.String(), "deadbeef") || !strings.Contains(log.String(), "bytes:4") {
		t.Fatal("calldata logged")
	}
	if d.UnmarshalJSON([]byte(`"0xzz"`)) == nil || d.Validate() == nil {
		t.Fatal("stale calldata survived error")
	}
}

func FuzzEVMScalarEncoding(f *testing.F) {
	for _, raw := range []string{`"0"`, `"1"`, `"` + max256 + `"`, `null`, `"0xdeadbeef"`, `"0x"`, `"\u0031"`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var n evm.Uint256
		if err := n.UnmarshalJSON(raw); err == nil {
			encoded, err := json.Marshal(n)
			if err != nil || !bytes.Equal(encoded, raw) {
				t.Fatal("uint encoding alias")
			}
			text, _ := n.Decimal()
			integer, ok := new(big.Int).SetString(text, 10)
			if !ok || integer.Sign() < 0 || integer.BitLen() > 256 {
				t.Fatal("uint range")
			}
		} else if n.Validate() == nil {
			t.Fatal("partial uint")
		}
		var g evm.GasLimit
		if g.UnmarshalJSON(raw) == nil {
			encoded, _ := json.Marshal(g)
			if !bytes.Equal(encoded, raw) {
				t.Fatal("gas encoding alias")
			}
			number, _ := g.Uint64()
			if number == 0 {
				t.Fatal("zero gas")
			}
		} else if g.Validate() == nil {
			t.Fatal("partial gas")
		}
		var data evm.Calldata
		if data.UnmarshalJSON(raw) == nil {
			encoded, _ := json.Marshal(data)
			if !bytes.Equal(encoded, raw) || data.Len() > evm.MaxCalldataBytes {
				t.Fatal("calldata encoding alias")
			}
		} else if data.Validate() == nil {
			t.Fatal("partial calldata")
		}
		var address evm.Address
		if address.UnmarshalJSON(raw) == nil {
			encoded, _ := json.Marshal(address)
			if !bytes.Equal(encoded, raw) {
				t.Fatal("address encoding alias")
			}
		} else if address.Validate() == nil {
			t.Fatal("partial address")
		}
	})
}
