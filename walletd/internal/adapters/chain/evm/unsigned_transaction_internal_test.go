package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
	"testing"
)

func sdkUnsignedPlan(t *testing.T) model.TransactionPlan {
	t.Helper()
	nonce, _ := model.NewNonce(7)
	gas, _ := model.NewGasLimit(21000)
	fee, _ := model.ParseUint256("20000000000")
	tip, _ := model.ParseUint256("1000000000")
	value, _ := model.ParseUint256("42")
	h := model.PlanHeader{PlanVersion: 1, ParserVersion: 1, Binding: chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: model.Namespace, Reference: "1"}, Profile: model.Descriptor().Ref}, Wallet: core.WalletRef{InstanceID: "instance", WalletID: "wallet"}, AddressID: "address", KeyRef: "key", BackendID: "local-hd/secp256k1/v1", DerivationScheme: model.DerivationScheme, DerivationPath: "m/1", RootIdentityHash: [32]byte{1}}}
	p, e := model.NewNativeTransferPlan(h, model.EIP1559Parameters{From: model.NewAddress([20]byte{1}), Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}, model.NativeTransferPlanFields{To: model.NewAddress([20]byte{2}), Amount: value})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestUnsignedSDKFieldGuardRejectsEveryMismatchAndSignatureSlot(t *testing.T) {
	p := sdkUnsignedPlan(t)
	base, id, e := buildUnsignedSDK(p)
	if e != nil || checkUnsignedSDK(p, base, id) != nil {
		t.Fatal(e)
	}
	edits := []func(*types.DynamicFeeTx){
		func(tx *types.DynamicFeeTx) { tx.ChainID = big.NewInt(2) }, func(tx *types.DynamicFeeTx) { tx.Nonce++ }, func(tx *types.DynamicFeeTx) { tx.Gas++ }, func(tx *types.DynamicFeeTx) { tx.GasFeeCap = big.NewInt(1) }, func(tx *types.DynamicFeeTx) { tx.GasTipCap = big.NewInt(0) }, func(tx *types.DynamicFeeTx) { tx.To = &common.Address{3} }, func(tx *types.DynamicFeeTx) { tx.Value = big.NewInt(43) }, func(tx *types.DynamicFeeTx) { tx.Data = []byte{1} }, func(tx *types.DynamicFeeTx) { tx.AccessList = types.AccessList{{Address: common.Address{1}}} }, func(tx *types.DynamicFeeTx) { tx.To = nil }, func(tx *types.DynamicFeeTx) { tx.V = big.NewInt(1) }, func(tx *types.DynamicFeeTx) { tx.R = big.NewInt(1) }, func(tx *types.DynamicFeeTx) { tx.S = big.NewInt(1) },
	}
	for i, edit := range edits {
		to := base.To()
		tx := types.DynamicFeeTx{ChainID: new(big.Int).Set(id), Nonce: base.Nonce(), GasFeeCap: base.GasFeeCap(), GasTipCap: base.GasTipCap(), Gas: base.Gas(), To: to, Value: base.Value(), Data: base.Data(), AccessList: types.AccessList{}}
		edit(&tx)
		if checkUnsignedSDK(p, types.NewTx(&tx), id) == nil {
			t.Fatal("SDK mismatch accepted", i)
		}
	}
	if checkUnsignedSDK(p, nil, id) == nil || checkUnsignedSDK(p, base, nil) == nil || checkUnsignedSDK(p, base, big.NewInt(2)) == nil {
		t.Fatal("missing/wrong signer chain accepted")
	}
	// Even changing BOTH the transaction and signer chain cannot override Plan.
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(2), Nonce: base.Nonce(), GasFeeCap: base.GasFeeCap(), GasTipCap: base.GasTipCap(), Gas: base.Gas(), To: base.To(), Value: base.Value()})
	if checkUnsignedSDK(p, tx, big.NewInt(2)) == nil {
		t.Fatal("transaction+signer chain drifted from Plan")
	}
	for _, tx := range []*types.Transaction{types.NewTx(&types.LegacyTx{To: base.To()}), types.NewTx(&types.AccessListTx{ChainID: id, To: base.To()})} {
		if checkUnsignedSDK(p, tx, id) == nil {
			t.Fatal("London support used as a permissive type allowlist")
		}
	}
}
