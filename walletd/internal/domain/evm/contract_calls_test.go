package evm_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func modelTokenPreparation(t testing.TB) evm.ERC20TransferPreparation {
	t.Helper()
	n := nativePreparation(t)
	f := n.Intent.Fields()
	intent, e := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: f.Scope, TokenContract: evm.NewAddress([20]byte{3}), To: f.To, Amount: f.Amount, Fees: f.Fees})
	if e != nil {
		t.Fatal(e)
	}
	return evm.ERC20TransferPreparation{Intent: intent, Source: n.Source, Capabilities: n.Capabilities, Parameters: n.Parameters}
}
func modelCallPreparation(t testing.TB) evm.TrustedContractCallPreparation {
	t.Helper()
	n := nativePreparation(t)
	f := n.Intent.Fields()
	data, _ := evm.ParseCalldata("0xdeadbeef")
	intent, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: f.Scope, ContractAddress: f.To, NativeValue: f.Amount, Calldata: data, Fees: f.Fees})
	if e != nil {
		t.Fatal(e)
	}
	return evm.TrustedContractCallPreparation{Intent: intent, Source: n.Source, Capabilities: n.Capabilities, Parameters: n.Parameters}
}
func TestContractPreparationSharedScopeCapabilitiesAndFeeChecks(t *testing.T) {
	token := modelTokenPreparation(t)
	call := modelCallPreparation(t)
	if token.Validate() != nil || call.Validate() != nil {
		t.Fatal("valid preparation rejected")
	}
	for _, which := range []string{"token", "call"} {
		for _, edit := range []string{"address", "chain", "backend", "curve", "hardened", "gas", "fee", "nonce"} {
			a := token
			b := call
			switch edit {
			case "address":
				a.Source.Ref.AddressID = "other"
				b.Source.Ref.AddressID = "other"
			case "chain":
				a.Source.Scope.Selection.Chain.Reference = "10"
				b.Source.Scope.Selection.Chain.Reference = "10"
			case "backend":
				a.Capabilities.BackendID = "other/v1"
				b.Capabilities.BackendID = "other/v1"
			case "curve":
				a.Capabilities.Signing.Curve = "ed25519"
				b.Capabilities.Signing.Curve = "ed25519"
			case "hardened":
				a.Capabilities.DerivesHardened = false
				b.Capabilities.DerivesHardened = false
			case "gas":
				a.Parameters.GasLimit = gas(t, 50001)
				b.Parameters.GasLimit = gas(t, 50001)
			case "fee":
				a.Parameters.MaxFeePerGas = amount(t, "30000000001")
				b.Parameters.MaxFeePerGas = amount(t, "30000000001")
			case "nonce":
				a.Parameters.Nonce = evm.Nonce{}
				b.Parameters.Nonce = evm.Nonce{}
			}
			var e error
			if which == "token" {
				e = a.Validate()
			} else {
				e = b.Validate()
			}
			if e == nil {
				t.Fatal("bad preparation accepted", which, edit)
			}
		}
	}
}
func TestContractAccountingKeepsTokenUnitsSeparateAndBoundsNativeValue(t *testing.T) {
	token := modelTokenPreparation(t)
	f := token.Intent.Fields()
	f.Amount = amount(t, max256)
	token.Intent, _ = evm.NewERC20TransferIntent(f)
	if token.Validate() != nil {
		t.Fatal("token amount was incorrectly added to native gas")
	}
	call := modelCallPreparation(t)
	cf := call.Intent.Fields()
	cf.NativeValue = amount(t, max256)
	if _, e := evm.NewEVMTrustedContractCallIntent(cf); e == nil {
		t.Fatal("native value plus fee overflow accepted")
	}
	d, e := evm.NewDecodedERC20Transfer(planHeader(), token.Parameters, f.TokenContract, evm.ERC20TransferArguments{Recipient: f.To, Amount: f.Amount})
	if e != nil || d.Amount() != f.Amount || d.AccountingMode() != evm.TransferAccounting {
		t.Fatal("token facts failed", e)
	}
	if args := (evm.ERC20TransferArguments{}); args.Validate() == nil {
		t.Fatal("missing ABI args accepted")
	}
}
func TestTrustedCallDecodedDataOwnershipAndExplicitAccounting(t *testing.T) {
	q := modelCallPreparation(t)
	fields := q.Intent.Fields()
	d, e := evm.NewDecodedTrustedContractCall(planHeader(), q.Parameters, evm.TrustedContractCallPlanFields{ContractAddress: fields.ContractAddress, NativeValue: fields.NativeValue, Data: fields.Calldata})
	if e != nil {
		t.Fatal(e)
	}
	if d.AccountingMode() != evm.OuterTransactionOnly || d.OperationKind() != evm.TrustedContractCall || !d.Data().Equal(fields.Calldata) {
		t.Fatal("wrong outer accounting")
	}
	raw, _ := d.Data().Bytes()
	raw[0] ^= 1
	again, _ := d.Data().Bytes()
	if raw[0] == again[0] {
		t.Fatal("decoded data exposed owned bytes")
	}
	view := d.Data()
	if view.UnmarshalText([]byte("0x01")) != nil || d.Data().Equal(view) {
		t.Fatal("replacing detached view changed decoded data")
	}
	if strings.Contains(fmt.Sprintf("%#v", d), "deadbeef") {
		t.Fatal("raw calldata logged")
	}
	token := modelTokenPreparation(t)
	tf := token.Intent.Fields()
	td, e := evm.NewDecodedERC20Transfer(planHeader(), token.Parameters, tf.TokenContract, evm.ERC20TransferArguments{Recipient: tf.To, Amount: tf.Amount})
	if e != nil {
		t.Fatal(e)
	}
	if data, e := json.Marshal(td); e == nil || len(data) != 0 {
		t.Fatal("implicit token decode JSON")
	}
	if json.Unmarshal([]byte(`{}`), &td) == nil || td.Validate() == nil {
		t.Fatal("stale token decode survived")
	}
	if data, e := json.Marshal(d); e == nil || len(data) != 0 {
		t.Fatal("implicit call decode JSON")
	}
	if json.Unmarshal([]byte(`{}`), &d) == nil || d.Validate() == nil {
		t.Fatal("stale call decode survived")
	}
}
func TestCalldataEqualityIncludesPresenceAndFullBytes(t *testing.T) {
	empty, _ := evm.NewCalldata(nil)
	a, _ := evm.ParseCalldata("0x0001")
	b, _ := evm.ParseCalldata("0x0001")
	c, _ := evm.ParseCalldata("0x0100")
	if empty.Equal(evm.Calldata{}) || a.Equal(c) || !a.Equal(b) || !empty.Equal(empty) {
		t.Fatal("wrong immutable data equality")
	}
}
