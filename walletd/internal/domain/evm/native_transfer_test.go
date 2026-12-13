package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Pure model tests use public shape fixtures. Actual point/address validation is
// independently exercised by adapter and real persisted-address integration tests.
func nativePreparation(t testing.TB) evm.NativeTransferPreparation {
	t.Helper()
	s := address.Scope{Wallet: core.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}, Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, KeyRef: "root-A", RootIdentityHash: [32]byte{1}, BackendID: wallet.LocalHDBackendID, Scheme: evm.DerivationScheme, Prefix: evm.DefaultAllocationPrefix()}
	path, _ := s.Path(0)
	var public [33]byte
	bytes, _ := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	copy(public[:], bytes)
	rec := address.Record{Ref: address.Ref{Wallet: s.Wallet, AddressID: "addr-A"}, OperationID: "allocate-A", Scope: s, Path: path, PublicKey: public, NormalizedAddress: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", State: address.StateAllocated, Version: 1, CreatedAt: time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC)}
	from, _ := evm.ParseCanonicalAddress(rec.NormalizedAddress)
	to := evm.NewAddress([20]byte{1})
	fees := evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 50000), MaxFeePerGas: amount(t, "30000000000"), MaxPriorityFeePerGas: amount(t, "2000000000")}
	intent, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: evm.IntentScope{Selection: s.Selection, From: rec.Ref}, To: to, Amount: amount(t, "100000000000000000"), Fees: fees})
	if e != nil {
		t.Fatal(e)
	}
	nonce, _ := evm.NewNonce(7)
	return evm.NativeTransferPreparation{Intent: intent, Source: rec, Capabilities: chain.KeyCapabilities{BackendID: s.BackendID, Signing: evm.Descriptor().Signing, DerivationScheme: evm.DerivationScheme, DerivesHardened: true, DerivesNonHardened: true}, Parameters: evm.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas(t, 21000), MaxFeePerGas: amount(t, "20000000000"), MaxPriorityFeePerGas: amount(t, "1000000000")}}
}
func TestNativePreparationChecksEachFeeCeilingWithoutTruncation(t *testing.T) {
	good := nativePreparation(t)
	if e := good.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*evm.NativeTransferPreparation){
		func(q *evm.NativeTransferPreparation) { q.Parameters.GasLimit = gas(t, 50001) },
		func(q *evm.NativeTransferPreparation) { q.Parameters.GasLimit = gas(t, 20999) },
		func(q *evm.NativeTransferPreparation) { q.Parameters.MaxFeePerGas = amount(t, "30000000001") },
		func(q *evm.NativeTransferPreparation) { q.Parameters.MaxPriorityFeePerGas = amount(t, "2000000001") },
		func(q *evm.NativeTransferPreparation) { q.Parameters.Nonce = evm.Nonce{} },
		func(q *evm.NativeTransferPreparation) { q.Parameters.MaxFeePerGas = amount(t, max256) },
	} {
		q := good
		edit(&q)
		if q.Validate() == nil {
			t.Fatal("invalid chosen parameter accepted")
		}
	}
	q := good
	q.Parameters.GasLimit = good.Intent.Fields().Fees.MaxGasLimit
	q.Parameters.MaxFeePerGas = good.Intent.Fields().Fees.MaxFeePerGas
	q.Parameters.MaxPriorityFeePerGas = good.Intent.Fields().Fees.MaxPriorityFeePerGas
	if q.Validate() != nil {
		t.Fatal("exact ceilings rejected")
	}
	// Comparing the full big-endian uint256 must distinguish values above 2^64.
	f := good.Intent.Fields()
	f.Fees.MaxFeePerGas = amount(t, "18446744073709551616")
	q.Intent, _ = evm.NewEVMNativeTransferIntent(f)
	q.Parameters = good.Parameters
	q.Parameters.MaxFeePerGas = amount(t, "18446744073709551617")
	if q.Validate() == nil {
		t.Fatal("fee comparison truncated to uint64")
	}
}
func TestNativePreparationBindsSourceAndRegisteredCapabilities(t *testing.T) {
	good := nativePreparation(t)
	for i, edit := range []func(*evm.NativeTransferPreparation){
		func(q *evm.NativeTransferPreparation) { q.Source.Ref.AddressID = "other" },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.Selection.Chain.Reference = "10" },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.Selection.Chain.Namespace = "other" },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.Selection.Profile.RulesVersion++ },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.Scheme = "other/v1" },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.BackendID = "other/v1" },
		func(q *evm.NativeTransferPreparation) {
			q.Source.NormalizedAddress = "0x0000000000000000000000000000000000000001"
		},
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.KeyRef = "" },
		func(q *evm.NativeTransferPreparation) { q.Source.Scope.RootIdentityHash = [32]byte{} },
		func(q *evm.NativeTransferPreparation) { q.Source.Path, _ = wallet.ParseDerivationPath("m/1") },
		func(q *evm.NativeTransferPreparation) { q.Source.State = "ARCHIVED" },
		func(q *evm.NativeTransferPreparation) { q.Source.Version = 2 },
		func(q *evm.NativeTransferPreparation) { q.Capabilities.Signing.Curve = "ed25519" },
		func(q *evm.NativeTransferPreparation) { q.Capabilities.DerivesHardened = false },
		func(q *evm.NativeTransferPreparation) { q.Capabilities.DerivesNonHardened = false },
	} {
		q := good
		edit(&q)
		if q.Validate() == nil {
			t.Fatal("wrong source/capability accepted", i)
		}
	}
}
func TestDecodedNativeTransferRetainsAllPublicParametersAndRejectsImplicitEncoding(t *testing.T) {
	q := nativePreparation(t)
	h := planHeader()
	d, e := evm.NewDecodedNativeTransfer(h, q.Parameters, evm.NativeTransferPlanFields{To: q.Intent.Fields().To, Amount: q.Intent.Fields().Amount})
	if e != nil {
		t.Fatal(e)
	}
	before := d
	q.Parameters.Nonce, _ = evm.NewNonce(9)
	h.Binding.KeyRef = "changed"
	if d != before || d.Header().Binding.KeyRef == h.Binding.KeyRef || d.Parameters() == q.Parameters || d.OperationKind() != evm.NativeTransfer || d.AccountingMode() != evm.TransferAccounting {
		t.Fatal("decoded facts changed")
	}
	if b, e := json.Marshal(d); e == nil || len(b) != 0 {
		t.Fatal("implicit JSON escaped")
	}
	if json.Unmarshal([]byte(`{}`), &d) == nil || d.Validate() == nil {
		t.Fatal("stale decoded value survived")
	}
	if (evm.DecodedNativeTransfer{}).Validate() == nil {
		t.Fatal("zero decode accepted")
	}
	q = nativePreparation(t)
	q.Parameters.GasLimit = gas(t, 20999)
	if d, e = evm.NewDecodedNativeTransfer(planHeader(), q.Parameters, evm.NativeTransferPlanFields{To: q.Intent.Fields().To, Amount: q.Intent.Fields().Amount}); e == nil || d != (evm.DecodedNativeTransfer{}) {
		t.Fatal("below-floor gas accepted")
	}
}
