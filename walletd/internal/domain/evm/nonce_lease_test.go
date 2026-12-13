package evm_test

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"testing"
	"time"
)

func nonceAccount() evm.NonceAccount {
	return evm.NonceAccount{InstanceID: "instance", Environment: "test", Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Address: evm.NewAddress([20]byte{1})}
}
func TestNonceAllocatorExactRangeAndMonotonicFloor(t *testing.T) {
	for _, v := range []struct{ next, confirmed, pending, want uint64 }{{0, 0, 0, 0}, {0, 7, 9, 9}, {12, 7, 9, 12}, {7, 12, 13, 13}, {1<<53 + 1, 0, 0, 1<<53 + 1}, {1<<63 + 1, 0, 0, 1<<63 + 1}, {^uint64(0) - 1, 0, 0, ^uint64(0) - 1}} {
		c := evm.NonceCursor{Account: nonceAccount(), Next: v.next, Version: 1}
		n, e := evm.AllocateNonce(c, v.confirmed, v.pending)
		got, getErr := n.Uint64()
		if e != nil || getErr != nil || got != v.want {
			t.Fatal(v, e, getErr, got)
		}
	}
	empty := evm.NonceCursor{Account: nonceAccount()}
	if n, e := evm.AllocateNonce(empty, 0, 0); e != nil || n.Validate() != nil {
		t.Fatal("scoped empty ledger", e)
	}
	for _, edit := range []func(*evm.NonceCursor){func(c *evm.NonceCursor) { c.Account.Environment = "" }, func(c *evm.NonceCursor) { c.Account.Chain.Namespace = "example" }, func(c *evm.NonceCursor) { c.Account.Chain.Reference = "01" }, func(c *evm.NonceCursor) { c.Version = core.StateVersion(core.MaxVersion) }, func(c *evm.NonceCursor) { c.Version = core.StateVersion(core.MaxVersion + 1) }, func(c *evm.NonceCursor) { c.Next = 1 }} {
		bad := empty
		edit(&bad)
		if _, e := evm.AllocateNonce(bad, 0, 0); e != core.ErrInvalidArgument {
			t.Fatal("bad cursor accepted", e)
		}
	}
	for _, floor := range []uint64{0, ^uint64(0)} {
		c := evm.NonceCursor{Account: nonceAccount(), Next: ^uint64(0), Version: 1}
		if n, e := evm.AllocateNonce(c, floor, floor); e != core.ErrInvalidTransition || n.Validate() == nil {
			t.Fatal("exhausted wrapped", e)
		}
	}
	if _, e := evm.AllocateNonce(empty, 9, 8); e != core.ErrInvalidArgument {
		t.Fatal("contradictory RPC nonce")
	}
}
func TestNonceLeaseRequiresCompleteScopedObservation(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	nonce, _ := evm.NewNonce(7)
	good := evm.NonceLease{Ref: evm.NonceLeaseRef{Wallet: core.WalletRef{InstanceID: "instance", WalletID: "wallet"}, RequestID: "request"}, Account: nonceAccount(), AddressID: "address", PlanVersion: 1, RequestHash: [32]byte{1}, Nonce: nonce, State: evm.NonceAllocated, Version: 1, Generation: 1, ObservedBlock: evm.BlockReference{Number: 1, Hash: [32]byte{1}}, ConfirmedNonce: 7, PendingNonce: 7, ObservedAt: now, CreatedAt: now}
	if good.Validate() != nil {
		t.Fatal("good lease")
	}
	for i, edit := range []func(*evm.NonceLease){
		func(l *evm.NonceLease) { l.Ref.RequestID = "" }, func(l *evm.NonceLease) { l.Ref.Wallet.InstanceID = "other" }, func(l *evm.NonceLease) { l.AddressID = "" }, func(l *evm.NonceLease) { l.PlanVersion++ }, func(l *evm.NonceLease) { l.RequestHash = [32]byte{} }, func(l *evm.NonceLease) { l.Nonce = evm.Nonce{} }, func(l *evm.NonceLease) { l.State = "RELEASED" }, func(l *evm.NonceLease) { l.Version++ }, func(l *evm.NonceLease) { l.ObservedBlock.Hash = [32]byte{} }, func(l *evm.NonceLease) { l.PendingNonce = 8 }, func(l *evm.NonceLease) { l.ConfirmedNonce = 8 }, func(l *evm.NonceLease) { l.CreatedAt = l.CreatedAt.Add(-time.Second) }, func(l *evm.NonceLease) { l.ObservedAt = time.Time{} },
	} {
		bad := good
		edit(&bad)
		if bad.Validate() == nil {
			t.Fatal("bad lease", i)
		}
	}
}
func FuzzEVMNonceAllocation(f *testing.F) {
	f.Add(uint64(0), uint64(0), uint64(0))
	f.Add(uint64(1<<63+1), uint64(1<<53+1), uint64(1<<53+2))
	f.Add(^uint64(0)-1, uint64(0), ^uint64(0)-1)
	f.Fuzz(func(t *testing.T, next, confirmed, pending uint64) {
		c := evm.NonceCursor{Account: nonceAccount(), Next: next, Version: 1}
		n, e := evm.AllocateNonce(c, confirmed, pending)
		if e == nil {
			v, err := n.Uint64()
			if err != nil || v != max(next, confirmed, pending) || v == ^uint64(0) || pending < confirmed {
				t.Fatal("nonce floor/precision/wrap")
			}
		}
	})
}
