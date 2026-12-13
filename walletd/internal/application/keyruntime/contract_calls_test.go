//go:build linux || darwin

package keyruntime

import (
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestContractCallsUseCommittedAddressWithoutSecretAccess(t *testing.T) {
	f := newAddressFixture(t)
	ctx := context.Background()
	allocated, e := f.service.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	var source address.Record
	expect(t, f.store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		source, e = tx.Addresses().Get(tx.Context(), allocated.Ref)
		return e
	}), nil)
	expect(t, f.r.WalletLocker().Lock(ctx, f.q.Wallet), nil)
	from, e := model.ParseCanonicalAddress(source.NormalizedAddress)
	expect(t, e, nil)
	to, e := model.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	expect(t, e, nil)
	contract, e := model.ParseCanonicalAddress("0x2222222222222222222222222222222222222222")
	expect(t, e, nil)
	amount, _ := model.ParseUint256("10000000")
	value, _ := model.ParseUint256("10000000000000000")
	gas, _ := model.NewGasLimit(100000)
	maxGas, _ := model.NewGasLimit(300000)
	fee, _ := model.ParseUint256("20000000000")
	maxFee, _ := model.ParseUint256("30000000000")
	tip, _ := model.ParseUint256("1000000000")
	maxTip, _ := model.ParseUint256("2000000000")
	nonce, _ := model.NewNonce(7)
	scope := model.IntentScope{Selection: source.Scope.Selection, From: source.Ref}
	fees := model.EIP1559FeeBounds{MaxGasLimit: maxGas, MaxFeePerGas: maxFee, MaxPriorityFeePerGas: maxTip}
	params := model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	intent, e := model.NewERC20TransferIntent(model.ERC20TransferFields{Scope: scope, TokenContract: contract, To: to, Amount: amount, Fees: fees})
	expect(t, e, nil)
	tq := model.ERC20TransferPreparation{Intent: intent, Source: source, Capabilities: localhd.KeyCapabilities(), Parameters: params}
	token := adapter.ERC20TransferCodec{}
	tp, e := token.Canonicalize(ctx, tq)
	expect(t, e, nil)
	expect(t, token.Verify(ctx, tq, tp), nil)
	data, _ := model.ParseCalldata("0x095ea7b3")
	callIntent, e := model.NewEVMTrustedContractCallIntent(model.TrustedContractCallFields{Scope: scope, ContractAddress: contract, NativeValue: value, Calldata: data, Fees: fees})
	expect(t, e, nil)
	cq := model.TrustedContractCallPreparation{Intent: callIntent, Source: source, Capabilities: localhd.KeyCapabilities(), Parameters: params}
	call := adapter.TrustedContractCallCodec{}
	cp, e := call.Canonicalize(ctx, cq)
	expect(t, e, nil)
	expect(t, call.Verify(ctx, cq, cp), nil)
	codec, e := canonicalcbor.NewEVMPlanCodec()
	expect(t, e, nil)
	for i, p := range []model.TransactionPlan{tp, cp} {
		encoded, e := codec.EncodePlan(p)
		expect(t, e, nil)
		restored, e := codec.DecodePlan(encoded)
		expect(t, e, nil)
		if i == 0 {
			expect(t, token.Verify(ctx, tq, restored), nil)
		} else {
			expect(t, call.Verify(ctx, cq, restored), nil)
		}
		before, e := codec.HashPlan(p)
		expect(t, e, nil)
		after, e := codec.HashPlan(restored)
		expect(t, e, nil)
		if before != after || restored.Header().Binding.RootIdentityHash != source.Scope.RootIdentityHash || restored.Header().Binding.DerivationPath != source.Path.String() {
			t.Fatal("committed root/path/plan commitment lost")
		}
	}
	if !tp.Value().IsZero() || tp.To() != contract || tp.AccountingMode() != model.TransferAccounting || cp.Value() != value || !cp.Data().Equal(data) || cp.AccountingMode() != model.OuterTransactionOnly {
		t.Fatal("operation/accounting confusion")
	}
	session, e := f.access.BeginAddressDerivation(ctx, f.q.Wallet, f.q.Lease)
	if session != nil {
		session.Close()
		t.Fatal("public codecs resurrected wallet lease")
	}
	if e == nil {
		t.Fatal("old locked lease became usable")
	}
}
