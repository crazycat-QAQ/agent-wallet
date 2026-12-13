package evm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	domainaddress "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func scope() evm.IntentScope {
	return evm.IntentScope{
		Selection: domainchain.Selection{Chain: domainchain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref},
		From:      domainaddress.Ref{Wallet: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}, AddressID: "address-1"},
	}
}

func fees(t testing.TB) evm.EIP1559FeeBounds {
	return evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 21000), MaxFeePerGas: amount(t, "2000000000"), MaxPriorityFeePerGas: amount(t, "1000000000")}
}

func TestThreeTypedIntentsHaveDistinctSemanticsAndImmutableFields(t *testing.T) {
	nativeFields := evm.NativeTransferFields{Scope: scope(), To: evm.NewAddress([20]byte{1}), Amount: amount(t, "1000000000000000000"), Fees: fees(t)}
	native, err := evm.NewEVMNativeTransferIntent(nativeFields)
	if err != nil || native.OperationKind() != evm.NativeTransfer {
		t.Fatal("native rejected", err)
	}
	nativeFields.Scope.Selection.Chain.Reference = "2"
	copy := native.Fields()
	copy.To = evm.NewAddress([20]byte{9})
	copy.Scope.From.AddressID = "other"
	if native.Fields().Scope != scope() || native.Fields().To != evm.NewAddress([20]byte{1}) {
		t.Fatal("mutable native intent")
	}
	// The maximum token amount plus gas would overflow uint256 if units were
	// incorrectly combined; an ERC20 quantity is not native gas spending.
	token, err := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: scope(), TokenContract: evm.NewAddress([20]byte{2}), To: evm.NewAddress([20]byte{1}), Amount: amount(t, max256), Fees: fees(t)})
	if err != nil || token.OperationKind() != evm.ERC20Transfer {
		t.Fatal("token/native units confused", err)
	}
	for _, input := range [][]byte{nil, {1}, {1, 2, 3}, {0x09, 0x5e, 0xa7, 0xb3}, bytes.Repeat([]byte{0xa5}, evm.MaxCalldataBytes)} {
		data, _ := evm.NewCalldata(input)
		call, err := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: scope(), ContractAddress: evm.NewAddress([20]byte{3}), NativeValue: amount(t, "0"), Calldata: data, Fees: fees(t)})
		if err != nil || call.OperationKind() != evm.TrustedContractCall {
			t.Fatal("arbitrary trusted data rejected", err)
		}
		got, _ := call.Fields().Calldata.Bytes()
		if !bytes.Equal(input, got) {
			t.Fatal("data changed")
		}
		if len(got) > 0 {
			got[0] ^= 0xff
		}
		retained, _ := call.Fields().Calldata.Bytes()
		if !bytes.Equal(input, retained) {
			t.Fatal("intent data alias")
		}
		changed := call.Fields()
		changed.ContractAddress = evm.NewAddress([20]byte{4})
		if call.Fields().ContractAddress == changed.ContractAddress {
			t.Fatal("mutable call fields")
		}
	}
}

func TestIntentMissingFieldsAndWrongChainProfileFailClosed(t *testing.T) {
	good := evm.NativeTransferFields{Scope: scope(), To: evm.NewAddress([20]byte{}), Amount: amount(t, "0"), Fees: fees(t)}
	if _, err := evm.NewEVMNativeTransferIntent(good); err != nil {
		t.Fatal("explicit zero is a shape value", err)
	}
	mutations := []func(*evm.NativeTransferFields){
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Chain.Namespace = "example" },
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Chain.Reference = "0" },
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Chain.Reference = "01" },
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Chain.Reference = "-1" },
		func(f *evm.NativeTransferFields) {
			f.Scope.Selection.Chain.Reference = new(big.Int).Lsh(big.NewInt(1), 256).String()
		},
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Profile.ID = "evm/unknown" },
		func(f *evm.NativeTransferFields) { f.Scope.Selection.Profile.RulesVersion++ },
		func(f *evm.NativeTransferFields) { f.Scope.From.Wallet.InstanceID = "" },
		func(f *evm.NativeTransferFields) { f.Scope.From.Wallet.WalletID = "" },
		func(f *evm.NativeTransferFields) { f.Scope.From.AddressID = "" },
		func(f *evm.NativeTransferFields) { f.To = evm.Address{} },
		func(f *evm.NativeTransferFields) { f.Amount = evm.Uint256{} },
		func(f *evm.NativeTransferFields) { f.Fees = evm.EIP1559FeeBounds{} },
	}
	for index, mutate := range mutations {
		bad := good
		mutate(&bad)
		got, err := evm.NewEVMNativeTransferIntent(bad)
		if err != domaincore.ErrInvalidArgument || got.Validate() == nil {
			t.Fatal("invalid native accepted", index)
		}
	}
	tokenFields := evm.ERC20TransferFields{Scope: scope(), TokenContract: evm.NewAddress([20]byte{1}), To: good.To, Amount: good.Amount, Fees: good.Fees}
	for index, mutate := range []func(*evm.ERC20TransferFields){func(f *evm.ERC20TransferFields) { f.TokenContract = evm.Address{} }, func(f *evm.ERC20TransferFields) { f.To = evm.Address{} }, func(f *evm.ERC20TransferFields) { f.Amount = evm.Uint256{} }, func(f *evm.ERC20TransferFields) { f.Scope = evm.IntentScope{} }, func(f *evm.ERC20TransferFields) { f.Fees = evm.EIP1559FeeBounds{} }} {
		bad := tokenFields
		mutate(&bad)
		if got, err := evm.NewERC20TransferIntent(bad); err == nil || got.Validate() == nil {
			t.Fatal("invalid token accepted", index)
		}
	}
	data, _ := evm.NewCalldata(nil)
	callFields := evm.TrustedContractCallFields{Scope: scope(), ContractAddress: good.To, NativeValue: good.Amount, Calldata: data, Fees: good.Fees}
	for index, mutate := range []func(*evm.TrustedContractCallFields){func(f *evm.TrustedContractCallFields) { f.ContractAddress = evm.Address{} }, func(f *evm.TrustedContractCallFields) { f.NativeValue = evm.Uint256{} }, func(f *evm.TrustedContractCallFields) { f.Calldata = evm.Calldata{} }, func(f *evm.TrustedContractCallFields) { f.Scope = evm.IntentScope{} }, func(f *evm.TrustedContractCallFields) { f.Fees = evm.EIP1559FeeBounds{} }} {
		bad := callFields
		mutate(&bad)
		if got, err := evm.NewEVMTrustedContractCallIntent(bad); err == nil || got.Validate() == nil {
			t.Fatal("invalid call accepted", index)
		}
	}
	if (evm.EVMNativeTransferIntent{}).Validate() == nil || (evm.ERC20TransferIntent{}).Validate() == nil || (evm.EVMTrustedContractCallIntent{}).Validate() == nil {
		t.Fatal("zero intent accepted")
	}
	maxChain := scope().Selection
	maxChain.Chain.Reference = max256
	if evm.ValidateSelection(maxChain) != nil {
		t.Fatal("chain ID was narrowed to machine integer")
	}
}

func TestFeeBoundsCheckedWithoutTruncation(t *testing.T) {
	zero := amount(t, "0")
	good := fees(t)
	total, err := good.MaxNativeFee()
	if text, _ := total.Decimal(); err != nil || text != "42000000000000" {
		t.Fatal("wrong fee product")
	}
	for index, mutate := range []func(*evm.EIP1559FeeBounds){
		func(f *evm.EIP1559FeeBounds) { f.MaxGasLimit = evm.GasLimit{} },
		func(f *evm.EIP1559FeeBounds) { f.MaxFeePerGas = evm.Uint256{} },
		func(f *evm.EIP1559FeeBounds) { f.MaxPriorityFeePerGas = evm.Uint256{} },
		func(f *evm.EIP1559FeeBounds) { f.MaxPriorityFeePerGas = amount(t, "2000000001") },
		func(f *evm.EIP1559FeeBounds) { f.MaxFeePerGas = amount(t, max256); f.MaxGasLimit = gas(t, 2) },
	} {
		bad := good
		mutate(&bad)
		if fee, err := bad.MaxNativeFee(); err != domaincore.ErrInvalidArgument || fee.Validate() == nil {
			t.Fatal("bad fee accepted", index)
		}
	}
	maximum := evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 1), MaxFeePerGas: amount(t, max256), MaxPriorityFeePerGas: zero}
	if maximum.Validate() != nil {
		t.Fatal("maximum valid gas product rejected")
	}
	fields := evm.NativeTransferFields{Scope: scope(), To: evm.NewAddress([20]byte{}), Amount: amount(t, "1"), Fees: maximum}
	if _, err := evm.NewEVMNativeTransferIntent(fields); err == nil {
		t.Fatal("value + fee overflow accepted")
	}
	data, _ := evm.NewCalldata(nil)
	if _, err := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: scope(), ContractAddress: fields.To, NativeValue: fields.Amount, Calldata: data, Fees: maximum}); err == nil {
		t.Fatal("trusted value + fee overflow accepted")
	}
	fields.Amount = zero
	if _, err := evm.NewEVMNativeTransferIntent(fields); err != nil {
		t.Fatal("exact max rejected")
	}
	zeroFees := evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 1), MaxFeePerGas: zero, MaxPriorityFeePerGas: zero}
	if zeroFees.Validate() != nil {
		t.Fatal("explicit zero fee rejected structurally")
	}
}

func TestIntentCannotUseDefaultJSONOrLogCalldata(t *testing.T) {
	data, _ := evm.ParseCalldata("0xdeadbeef")
	call, _ := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: scope(), ContractAddress: evm.NewAddress([20]byte{1}), NativeValue: amount(t, "0"), Calldata: data, Fees: fees(t)})
	native, _ := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: scope(), To: evm.NewAddress([20]byte{1}), Amount: amount(t, "1"), Fees: fees(t)})
	token, _ := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: scope(), TokenContract: evm.NewAddress([20]byte{1}), To: evm.NewAddress([20]byte{2}), Amount: amount(t, "1"), Fees: fees(t)})
	for _, intent := range []any{native, token, call} {
		if encoded, err := json.Marshal(intent); err == nil || encoded != nil {
			t.Fatal("incomplete implicit codec")
		}
		if strings.Contains(fmt.Sprintf("%#v", intent), "deadbeef") {
			t.Fatal("intent logged data")
		}
	}
	if json.Unmarshal([]byte(`{}`), &call) == nil || call.Validate() == nil || json.Unmarshal([]byte(`{}`), &native) == nil || native.Validate() == nil || json.Unmarshal([]byte(`{}`), &token) == nil || token.Validate() == nil {
		t.Fatal("stale intent/default JSON accepted")
	}
}

func FuzzEVMIntentBoundaries(f *testing.F) {
	f.Add("1", "0", uint64(21000), "2000000000", "1000000000", []byte{1, 2, 3})
	f.Add("01", max256, uint64(2), max256, "0", []byte{})
	f.Fuzz(func(t *testing.T, chainID, valueText string, gasValue uint64, feeText, tipText string, data []byte) {
		value, ve := evm.ParseUint256(valueText)
		fee, fe := evm.ParseUint256(feeText)
		tip, te := evm.ParseUint256(tipText)
		gas, ge := evm.NewGasLimit(gasValue)
		calldata, de := evm.NewCalldata(data)
		intentScope := scope()
		intentScope.Selection.Chain.Reference = chainID
		bounds := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
		call, err := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: intentScope, ContractAddress: evm.NewAddress([20]byte{1}), NativeValue: value, Calldata: calldata, Fees: bounds})
		if err != nil {
			if call.Validate() == nil {
				t.Fatal("partial intent")
			}
			return
		}
		if ve != nil || fe != nil || te != nil || ge != nil || de != nil || call.Validate() != nil {
			t.Fatal("invalid component accepted")
		}
		// Independent arithmetic oracle: no uint64/uint256 wraparound, fee cap
		// ordering and outer value+fee remain representable.
		v, _ := new(big.Int).SetString(valueText, 10)
		fc, _ := new(big.Int).SetString(feeText, 10)
		tc, _ := new(big.Int).SetString(tipText, 10)
		total := new(big.Int).Add(v, new(big.Int).Mul(fc, new(big.Int).SetUint64(gasValue)))
		if tc.Cmp(fc) > 0 || total.BitLen() > 256 {
			t.Fatal("overflow/order accepted")
		}
		got, _ := call.Fields().Calldata.Bytes()
		if !bytes.Equal(got, data) {
			t.Fatal("trusted data changed")
		}
	})
}
