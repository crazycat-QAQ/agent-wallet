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

func TestNativeTransferUsesCommittedAddressWithoutOpeningPrivateMaterial(t *testing.T) {
	f := newAddressFixture(t)
	ctx := context.Background()
	allocated, e := f.service.DeriveAddress(ctx, f.q)
	expect(t, e, nil)
	var stored address.Record
	expect(t, f.store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		stored, e = tx.Addresses().Get(tx.Context(), allocated.Ref)
		return e
	}), nil)
	if stored != allocated {
		t.Fatal("address source was not the committed record")
	}
	// This codec is public computation. Locking after address allocation must not
	// make it depend on Seed/WDK or manufacture a new unlock/signing permission.
	expect(t, f.r.WalletLocker().Lock(ctx, f.q.Wallet), nil)
	from, e := model.ParseCanonicalAddress(stored.NormalizedAddress)
	expect(t, e, nil)
	to, e := model.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	expect(t, e, nil)
	gas, _ := model.NewGasLimit(21000)
	limit, _ := model.NewGasLimit(50000)
	amount, _ := model.ParseUint256("100000000000000000")
	feeCap, _ := model.ParseUint256("30000000000")
	tipCap, _ := model.ParseUint256("2000000000")
	fee, _ := model.ParseUint256("20000000000")
	tip, _ := model.ParseUint256("1000000000")
	nonce, _ := model.NewNonce(7)
	intent, e := model.NewEVMNativeTransferIntent(model.NativeTransferFields{Scope: model.IntentScope{Selection: stored.Scope.Selection, From: stored.Ref}, To: to, Amount: amount, Fees: model.EIP1559FeeBounds{MaxGasLimit: limit, MaxFeePerGas: feeCap, MaxPriorityFeePerGas: tipCap}})
	expect(t, e, nil)
	q := model.NativeTransferPreparation{Intent: intent, Source: stored, Capabilities: localhd.KeyCapabilities(), Parameters: model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}}
	native := adapter.NativeTransferCodec{}
	p, e := native.Canonicalize(ctx, q)
	expect(t, e, nil)
	expect(t, native.Verify(ctx, q, p), nil)
	if p.Header().Binding.RootIdentityHash != stored.Scope.RootIdentityHash || p.Header().Binding.DerivationPath != stored.Path.String() || p.Parameters().From != from {
		t.Fatal("registered root/path/sender lost")
	}
	codec, e := canonicalcbor.NewEVMPlanCodec()
	expect(t, e, nil)
	encoded, e := codec.EncodePlan(p)
	expect(t, e, nil)
	decoded, e := codec.DecodePlan(encoded)
	expect(t, e, nil)
	expect(t, native.Verify(ctx, q, decoded), nil)
	before, e := codec.HashPlan(p)
	expect(t, e, nil)
	after, e := codec.HashPlan(decoded)
	expect(t, e, nil)
	if before != after {
		t.Fatal("canonical native plan hash drift")
	}
	// Public Canonicalize did not unseal the old wallet lease.
	session, e := f.access.BeginAddressDerivation(ctx, f.q.Wallet, f.q.Lease)
	if session != nil {
		session.Close()
		t.Fatal("semantic validation resurrected a wallet lease")
	}
	if e == nil {
		t.Fatal("locked lease unexpectedly valid")
	}
}
