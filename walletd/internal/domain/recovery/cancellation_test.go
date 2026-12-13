package recovery_test

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
)

func TestCancellationBatchBindsEveryNonceAndCost(t *testing.T) {
	gas, _ := evm.NewGasLimit(21000)
	num := func(s string) evm.Uint256 {
		n, e := evm.ParseUint256(s)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	binding := chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, Wallet: core.WalletRef{InstanceID: "new-A", WalletID: "W1"}, AddressID: "address-1", KeyRef: "K1", BackendID: wallet.MPCBackendID, DerivationScheme: evm.DerivationScheme, DerivationPath: "m/44'/60'/0'/0/0", RootIdentityHash: [32]byte{1}}
	a := r.Cancellation{Binding: binding, Parent: "original", Sender: evm.NewAddress([20]byte{1}), Nonce: 9, Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: num("4"), MaxPriorityFeePerGas: num("2")}}
	b := a
	b.Nonce++
	b.Parent = "another"
	b.Fees.MaxFeePerGas = num("5")
	batch := r.CancellationBatch{RecipientPublic: [32]byte{1}, RecipientVersion: 1, ID: "batch", Recovery: "R1", Wallet: "W1", Environment: "test", Policy: "B", Local: "new-A", KeyRef: "K1", Config: identity.MessageDigest{1}, Expiry: 100, TotalGas: num("189000"), Plans: []r.Cancellation{a, b}}
	hash, e := batch.Digest()
	if e != nil {
		t.Fatal(e)
	}
	batch.TotalGas = num("188999")
	if _, e = batch.Digest(); e != quota.Insufficient {
		t.Fatal("accepted underfunded batch", e)
	}
	batch.TotalGas = num("189000")
	batch.Plans[1] = a
	if _, e = batch.Digest(); e == nil {
		t.Fatal("duplicate nonce")
	}
	batch.Plans[0], batch.Plans[1] = b, a
	if _, e = batch.Digest(); e == nil {
		t.Fatal("noncanonical order")
	}
	batch.Plans[0], batch.Plans[1] = a, b
	batch.RecipientPublic[0]++
	if changed, e := batch.Digest(); e != nil || changed == hash {
		t.Fatal("unbound recipient", e)
	}
}
