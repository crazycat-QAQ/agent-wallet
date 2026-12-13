//go:build linux || darwin

package keyruntime

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func TestUnsignedTransactionFromCommittedAddressNeedsNoPrivateMaterial(t *testing.T) {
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
	expect(t, f.r.InstanceLocker().Seal(ctx, testInstance), nil)
	from, e := model.ParseCanonicalAddress(source.NormalizedAddress)
	expect(t, e, nil)
	to, e := model.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	expect(t, e, nil)
	contract, e := model.ParseCanonicalAddress("0x2222222222222222222222222222222222222222")
	expect(t, e, nil)
	gas, _ := model.NewGasLimit(100000)
	limit, _ := model.NewGasLimit(300000)
	value, _ := model.ParseUint256("10000000000000000")
	amount, _ := model.ParseUint256("10000000")
	fee, _ := model.ParseUint256("20000000000")
	feeCap, _ := model.ParseUint256("30000000000")
	tip, _ := model.ParseUint256("1000000000")
	tipCap, _ := model.ParseUint256("2000000000")
	nonce, _ := model.NewNonce(7)
	scope := model.IntentScope{Selection: source.Scope.Selection, From: source.Ref}
	fees := model.EIP1559FeeBounds{MaxGasLimit: limit, MaxFeePerGas: feeCap, MaxPriorityFeePerGas: tipCap}
	params := model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	caps := localhd.KeyCapabilities()
	ni, e := model.NewEVMNativeTransferIntent(model.NativeTransferFields{Scope: scope, To: to, Amount: value, Fees: fees})
	expect(t, e, nil)
	np, e := (adapter.NativeTransferCodec{}).Canonicalize(ctx, model.NativeTransferPreparation{Intent: ni, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	ti, e := model.NewERC20TransferIntent(model.ERC20TransferFields{Scope: scope, TokenContract: contract, To: to, Amount: amount, Fees: fees})
	expect(t, e, nil)
	tp, e := (adapter.ERC20TransferCodec{}).Canonicalize(ctx, model.ERC20TransferPreparation{Intent: ti, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	data, _ := model.ParseCalldata("0x095ea7b3")
	ci, e := model.NewEVMTrustedContractCallIntent(model.TrustedContractCallFields{Scope: scope, ContractAddress: contract, NativeValue: value, Calldata: data, Fees: fees})
	expect(t, e, nil)
	cp, e := (adapter.TrustedContractCallCodec{}).Canonicalize(ctx, model.TrustedContractCallPreparation{Intent: ci, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	wire, e := canonicalcbor.NewEVMPlanCodec()
	expect(t, e, nil)
	builder := adapter.EIP1559UnsignedCodec{}
	for _, p := range []model.TransactionPlan{np, tp, cp} {
		encoded, e := wire.EncodePlan(p)
		expect(t, e, nil)
		restored, e := wire.DecodePlan(encoded)
		expect(t, e, nil)
		u, e := builder.BuildUnsigned(ctx, restored)
		expect(t, e, nil)
		expect(t, builder.VerifyUnsigned(ctx, p, u), nil)
		digest, e := builder.BuildSigningDigest(ctx, p)
		expect(t, e, nil)
		if digest != u.SigningDigest() || !u.Plan().Equal(p) || u.Plan().Header().Binding.RootIdentityHash != source.Scope.RootIdentityHash || u.Plan().Header().Binding.DerivationPath != source.Path.String() {
			t.Fatal("registered plan/digest binding lost")
		}
	}
	// These public components do not unseal the instance or restore an old lease.
	session, e := f.access.BeginAddressDerivation(ctx, f.q.Wallet, f.q.Lease)
	if session != nil {
		session.Close()
		t.Fatal("unsigned builder resurrected lease")
	}
	if e == nil {
		t.Fatal("old lease became usable after Seal")
	}
}
