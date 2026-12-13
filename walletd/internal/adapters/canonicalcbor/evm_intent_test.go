package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"os"
	"strconv"
	"testing"
)

func TestEVMIntentMatchesIndependentVectors(t *testing.T) {
	raw, e := os.ReadFile("testdata/evm-intent-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vectors []struct {
		Name, Kind, Gas, Fee, Tip, To, Amount string
		Token, Data                           *string
		Encoded, Hash                         string
	}
	if json.Unmarshal(raw, &vectors) != nil {
		t.Fatal("vectors")
	}
	c, _ := NewEVMIntentCodec()
	for _, v := range vectors {
		encoded, _ := hex.DecodeString(v.Encoded)
		i, e := c.DecodeIntent(encoded)
		if e != nil {
			t.Fatal(v.Name, e)
		}
		got, e := c.EncodeIntent(i)
		if e != nil || !bytes.Equal(got, encoded) {
			t.Fatal("independent encoding", v.Name, e)
		}
		h, e := c.HashIntent(i)
		if e != nil || hex.EncodeToString(h[:]) != v.Hash {
			t.Fatal("independent hash", v.Name, e)
		}
		gas, _ := i.Fees().MaxGasLimit.Uint64()
		wantGas, _ := strconv.ParseUint(v.Gas, 10, 64)
		if gas != wantGas || string(i.OperationKind()) != v.Kind {
			t.Fatal("integer/branch precision")
		}
	}
}
func intentTestValue(t *testing.T, dataSize int) evm.TransactionIntent {
	t.Helper()
	gas, _ := evm.NewGasLimit(2000000)
	fee, _ := evm.ParseUint256("10")
	tip, _ := evm.ParseUint256("1")
	amount, _ := evm.ParseUint256("100")
	data, _ := evm.NewCalldata(bytes.Repeat([]byte{1}, dataSize))
	i, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: evm.IntentScope{Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, From: address.Ref{Wallet: core.WalletRef{InstanceID: "instance", WalletID: "wallet"}, AddressID: "address"}}, ContractAddress: evm.NewAddress([20]byte{1}), NativeValue: amount, Calldata: data, Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}})
	if e != nil {
		t.Fatal(e)
	}
	v, e := evm.ContractIntent(i)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestIntentFeeSelectionVersions(t *testing.T) {
	codec, _ := NewEVMIntentCodec()
	raw, err := codec.EncodeIntent(intentTestValue(t, 4))
	if err != nil {
		t.Fatal(err)
	}
	var dto evmIntentDTO
	if err = codec.modes.dec.Unmarshal(raw, &dto); err != nil {
		t.Fatal(err)
	}
	dto.Version = 2
	for _, mode := range []evm.FeeSelection{evm.FeesExact, evm.FeesAutomatic} {
		if mode == evm.FeesAutomatic {
			dto.Fees = nil
		}
		encoded, err := codec.modes.enc.Marshal(dto)
		if err != nil {
			t.Fatal(err)
		}
		intent, err := codec.DecodeIntent(encoded)
		if err != nil || intent.Scope().FeeSelection != mode {
			t.Fatalf("mode %s: %v", mode, err)
		}
		roundtrip, err := codec.EncodeIntent(intent)
		if err != nil || !bytes.Equal(encoded, roundtrip) {
			t.Fatalf("round trip %s: %v", mode, err)
		}
	}
	dto.Version = 1
	encoded, _ := codec.modes.enc.Marshal(dto)
	if _, err = codec.DecodeIntent(encoded); err == nil {
		t.Fatal("legacy intent accepted null fees")
	}
}

func TestEVMIntentStrictSchemaAndFullCommitment(t *testing.T) {
	c, _ := NewEVMIntentCodec()
	good := intentTestValue(t, 4)
	raw, _ := c.EncodeIntent(good)
	hash, _ := c.HashIntent(good)
	var dto evmIntentDTO
	if c.modes.dec.Unmarshal(raw, &dto) != nil {
		t.Fatal("decode dto")
	}
	for _, mutate := range []func(*evmIntentDTO){func(d *evmIntentDTO) { d.Domain = "other" }, func(d *evmIntentDTO) { d.Version = 3 }, func(d *evmIntentDTO) { d.Scope.Rules++ }, func(d *evmIntentDTO) { d.Operation = "unknown" }, func(d *evmIntentDTO) { d.Data = nil }, func(d *evmIntentDTO) { d.Token = []byte{} }, func(d *evmIntentDTO) { d.Amount = nil }, func(d *evmIntentDTO) { d.To = d.To[:19] }} {
		bad := dto
		mutate(&bad)
		encoded, _ := c.modes.enc.Marshal(bad)
		out, e := c.DecodeIntent(encoded)
		if e != core.ErrInvalidMessageEncoding || out.Validate() == nil {
			t.Fatal("bad schema", e)
		}
	}
	for _, mutate := range []func(*evmIntentDTO){func(d *evmIntentDTO) { d.Scope.Address = "other" }, func(d *evmIntentDTO) { d.Scope.Wallet = "other" }, func(d *evmIntentDTO) { d.Scope.Instance = "other" }, func(d *evmIntentDTO) { d.Scope.ChainID = "2" }, func(d *evmIntentDTO) { d.Fees.Gas++ }, func(d *evmIntentDTO) { d.Fees.Fee = bytes.Repeat([]byte{0}, 32) }, func(d *evmIntentDTO) { d.Data = []byte{9} }, func(d *evmIntentDTO) { d.Amount = bytes.Repeat([]byte{0}, 32) }, func(d *evmIntentDTO) { d.To = bytes.Repeat([]byte{9}, 20) }} {
		bad := dto
		mutate(&bad)
		encoded, _ := c.modes.enc.Marshal(bad)
		out, e := c.DecodeIntent(encoded)
		if e == nil {
			other, _ := c.HashIntent(out)
			if other == hash {
				t.Fatal("field omitted from commitment")
			}
		}
	}
	var object map[uint64]any
	c.modes.dec.Unmarshal(raw, &object)
	object[99] = "extra"
	extra, _ := c.modes.enc.Marshal(object)
	if _, e := c.DecodeIntent(extra); e == nil {
		t.Fatal("unknown field")
	}
	delete(object, 99)
	delete(object, 8)
	missing, _ := c.modes.enc.Marshal(object)
	if _, e := c.DecodeIntent(missing); e == nil {
		t.Fatal("missing null")
	}
	duplicate := append([]byte{0xaa}, raw[1:]...)
	key, _ := c.modes.enc.Marshal(uint64(1))
	value, _ := c.modes.enc.Marshal(EVMIntentDomain)
	duplicate = append(duplicate, key...)
	duplicate = append(duplicate, value...)
	if _, e := c.DecodeIntent(duplicate); e == nil {
		t.Fatal("duplicate field")
	}
	maximum := intentTestValue(t, evm.MaxCalldataBytes)
	maxRaw, e := c.EncodeIntent(maximum)
	if e != nil {
		t.Fatal(e)
	}
	out, e := c.DecodeIntent(maxRaw)
	if e != nil {
		t.Fatal(e)
	}
	call, _ := out.Contract()
	if call.Fields().Calldata.Len() != evm.MaxCalldataBytes {
		t.Fatal("maximum data lost")
	}
	if _, e := c.DecodeIntent(make([]byte, MaxEVMIntentEncodedBytes+1)); e == nil {
		t.Fatal("unbounded decoding")
	}
	if _, e := json.Marshal(good); e == nil {
		t.Fatal("implicit Intent JSON")
	}
}
func FuzzEVMIntentCanonical(f *testing.F) {
	c, _ := NewEVMIntentCodec()
	raw, _ := os.ReadFile("testdata/evm-intent-v1/vectors.json")
	var vectors []struct{ Encoded string }
	json.Unmarshal(raw, &vectors)
	for _, v := range vectors {
		b, _ := hex.DecodeString(v.Encoded)
		f.Add(b)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		i, e := c.DecodeIntent(raw)
		if e == nil {
			encoded, e := c.EncodeIntent(i)
			if e != nil || !bytes.Equal(raw, encoded) {
				t.Fatal("noncanonical accepted")
			}
			if _, e := c.HashIntent(i); e != nil {
				t.Fatal(e)
			}
		}
	})
}
