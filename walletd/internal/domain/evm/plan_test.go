package evm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func planHeader() evm.PlanHeader {
	return evm.PlanHeader{PlanVersion: 1, ParserVersion: 1, Binding: domainchain.PlanBinding{
		Selection: scope().Selection, Wallet: scope().From.Wallet, AddressID: "address-1", KeyRef: "key-1",
		BackendID: "local-hd/secp256k1/v1", DerivationScheme: evm.DerivationScheme, DerivationPath: "m/44'/60'/0'/0/0", RootIdentityHash: [32]byte{1},
	}}
}
func planParameters(t testing.TB) evm.EIP1559Parameters {
	nonce, _ := evm.NewNonce(0)
	return evm.EIP1559Parameters{From: evm.NewAddress([20]byte{1}), Nonce: nonce, GasLimit: gas(t, 100000), MaxFeePerGas: amount(t, "2000000000"), MaxPriorityFeePerGas: amount(t, "1000000000")}
}

func TestPlanNonceZeroAndEIP2681Boundary(t *testing.T) {
	for _, n := range []uint64{0, 1, 1<<53 + 1, ^uint64(0) - 1} {
		got, err := evm.NewNonce(n)
		value, getErr := got.Uint64()
		if err != nil || getErr != nil || value != n {
			t.Fatal("nonce precision/zero lost")
		}
	}
	if n, err := evm.NewNonce(^uint64(0)); err != domaincore.ErrInvalidArgument || n.Validate() == nil {
		t.Fatal("exhausted nonce accepted")
	}
	if (evm.Nonce{}).Validate() == nil {
		t.Fatal("missing nonce became zero")
	}
}

func TestPlanHeaderBindsFullScopeAndRejectsWrongRules(t *testing.T) {
	good := planHeader()
	if good.Validate() != nil {
		t.Fatal("valid binding rejected")
	}
	for index, mutate := range []func(*evm.PlanHeader){
		func(h *evm.PlanHeader) { h.Binding.Selection.Chain.Namespace = "example" },
		func(h *evm.PlanHeader) { h.Binding.Selection.Chain.Reference = "01" },
		func(h *evm.PlanHeader) { h.Binding.Selection.Profile.ID = "evm/unknown/v1" },
		func(h *evm.PlanHeader) { h.Binding.Selection.Profile.RulesVersion++ },
		func(h *evm.PlanHeader) { h.PlanVersion = 0 }, func(h *evm.PlanHeader) { h.PlanVersion++ },
		func(h *evm.PlanHeader) { h.ParserVersion++ },
		func(h *evm.PlanHeader) { h.Binding.Wallet.InstanceID = "" }, func(h *evm.PlanHeader) { h.Binding.Wallet.WalletID = "" },
		func(h *evm.PlanHeader) { h.Binding.AddressID = "" }, func(h *evm.PlanHeader) { h.Binding.KeyRef = "" },
		func(h *evm.PlanHeader) { h.Binding.BackendID = "" }, func(h *evm.PlanHeader) { h.Binding.RootIdentityHash = [32]byte{} },
		func(h *evm.PlanHeader) { h.Binding.DerivationScheme = "other/v1" },
		func(h *evm.PlanHeader) { h.Binding.DerivationPath = "m" }, func(h *evm.PlanHeader) { h.Binding.DerivationPath = "m/01" },
	} {
		bad := good
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid header accepted", index)
		}
	}
}

func TestThreePlanBranchesAndImmutableOwnership(t *testing.T) {
	h, p := planHeader(), planParameters(t)
	native, err := evm.NewNativeTransferPlan(h, p, evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{2}), Amount: amount(t, "42")})
	if err != nil || native.OperationKind() != evm.NativeTransfer || native.AccountingMode() != evm.TransferAccounting || native.Data().Len() != 0 || native.Value() != amount(t, "42") || native.TransactionType() != 2 {
		t.Fatal("native branch", err)
	}
	h.Binding.KeyRef = "different"
	p.From = evm.NewAddress([20]byte{9})
	if native.Header().Binding.KeyRef != "key-1" || native.Parameters().From != evm.NewAddress([20]byte{1}) {
		t.Fatal("plan retained mutable input")
	}
	if _, err := native.ERC20Transfer(); err == nil {
		t.Fatal("wrong branch returned")
	}
	source := bytes.Repeat([]byte{0xab}, 68)
	data, _ := evm.NewCalldata(source)
	token, err := evm.NewERC20TransferPlan(planHeader(), planParameters(t), evm.ERC20TransferPlanFields{TokenContract: evm.NewAddress([20]byte{3}), Recipient: evm.NewAddress([20]byte{2}), Amount: amount(t, max256), Data: data})
	if err != nil || !token.Value().IsZero() || token.To() != evm.NewAddress([20]byte{3}) {
		t.Fatal("token branch/native units", err)
	}
	source[0] = 0
	got, _ := token.Data().Bytes()
	got[1] = 0
	if retained, _ := token.Data().Bytes(); retained[0] != 0xab || retained[1] != 0xab {
		t.Fatal("data alias")
	}
	// Arbitrary fixed-width data is not claimed to be valid transfer ABI. The
	// structural Plan and Hash are public commitments, never signing approval.
	for _, size := range []int{0, 1, 3, evm.MaxCalldataBytes} {
		data, _ := evm.NewCalldata(make([]byte, size))
		call, err := evm.NewTrustedContractCallPlan(planHeader(), planParameters(t), evm.TrustedContractCallPlanFields{ContractAddress: evm.NewAddress([20]byte{4}), NativeValue: amount(t, "0"), Data: data})
		if err != nil || call.AccountingMode() != evm.OuterTransactionOnly || call.Data().Len() != size {
			t.Fatal("trusted call branch", err)
		}
		if _, err := call.NativeTransfer(); err == nil {
			t.Fatal("trusted call gained transfer amount")
		}
		if _, err := call.ERC20Transfer(); err == nil {
			t.Fatal("trusted call gained token amount")
		}
	}
}

func TestPlanInvalidParametersAndBranchesFailWithZeroOutput(t *testing.T) {
	for index, mutate := range []func(*evm.EIP1559Parameters){
		func(p *evm.EIP1559Parameters) { p.From = evm.Address{} }, func(p *evm.EIP1559Parameters) { p.Nonce = evm.Nonce{} },
		func(p *evm.EIP1559Parameters) { p.GasLimit = evm.GasLimit{} }, func(p *evm.EIP1559Parameters) { p.MaxFeePerGas = evm.Uint256{} },
		func(p *evm.EIP1559Parameters) { p.MaxPriorityFeePerGas = amount(t, "2000000001") },
		func(p *evm.EIP1559Parameters) { p.MaxFeePerGas = amount(t, max256) },
	} {
		p := planParameters(t)
		mutate(&p)
		got, err := evm.NewNativeTransferPlan(planHeader(), p, evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{}), Amount: amount(t, "0")})
		if err == nil || got.ValidateStructure() == nil {
			t.Fatal("bad parameters accepted", index)
		}
	}
	if got, err := evm.NewNativeTransferPlan(planHeader(), planParameters(t), evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{}), Amount: amount(t, max256)}); err == nil || got.ValidateStructure() == nil {
		t.Fatal("native value + fee overflow")
	}
	for _, size := range []int{0, 67, 69} {
		data, _ := evm.NewCalldata(make([]byte, size))
		if got, err := evm.NewERC20TransferPlan(planHeader(), planParameters(t), evm.ERC20TransferPlanFields{TokenContract: evm.NewAddress([20]byte{}), Recipient: evm.NewAddress([20]byte{}), Amount: amount(t, "0"), Data: data}); err == nil || got.ValidateStructure() == nil {
			t.Fatal("bad ERC20 width accepted")
		}
	}
	if got, err := evm.NewTrustedContractCallPlan(planHeader(), planParameters(t), evm.TrustedContractCallPlanFields{ContractAddress: evm.NewAddress([20]byte{}), NativeValue: amount(t, "0")}); err == nil || got.ValidateStructure() == nil {
		t.Fatal("missing data accepted")
	}
	if (evm.TransactionPlan{}).ValidateStructure() == nil {
		t.Fatal("zero plan accepted")
	}
}

func TestPlanDefaultJSONAndLogsCannotPublishIncompletePlan(t *testing.T) {
	nonce, _ := evm.NewNonce(42)
	if encoded, err := json.Marshal(nonce); err == nil || encoded != nil {
		t.Fatal("implicit nonce JSON")
	}
	if json.Unmarshal([]byte(`{}`), &nonce) == nil || nonce.Validate() == nil {
		t.Fatal("stale nonce JSON reuse")
	}
	data, _ := evm.ParseCalldata("0xdeadbeef")
	plan, _ := evm.NewTrustedContractCallPlan(planHeader(), planParameters(t), evm.TrustedContractCallPlanFields{ContractAddress: evm.NewAddress([20]byte{2}), NativeValue: amount(t, "0"), Data: data})
	if encoded, err := json.Marshal(plan); err == nil || encoded != nil {
		t.Fatal("implicit plan JSON")
	}
	if strings.Contains(fmt.Sprintf("%#v", plan), "deadbeef") {
		t.Fatal("plan logged raw data")
	}
	if json.Unmarshal([]byte(`{}`), &plan) == nil || plan.ValidateStructure() == nil {
		t.Fatal("stale plan JSON reuse")
	}
}
