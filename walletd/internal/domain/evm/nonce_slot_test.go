package evm_test

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"testing"
)

func TestNonceSlotsPrioritizeSafeHoleAndKeepHighWater(t *testing.T) {
	account := nonceAccount()
	c := evm.NonceCursor{Account: account, Next: 9, Version: 3, Outstanding: 1}
	n, _ := evm.NewNonce(7)
	s := evm.NonceSlot{Account: account, Nonce: n, State: evm.NonceReusable, Lease: evm.NonceLeaseRef{Wallet: core.WalletRef{InstanceID: account.InstanceID, WalletID: "wallet"}, RequestID: "old"}, Generation: 1, Version: 2}
	selected, e := evm.SelectNonce(c, 7, 7, &s)
	if e != nil || selected.Nonce != n || selected.Generation != 2 || !selected.Reuse || selected.Cursor.Next != 9 {
		t.Fatal("safe hole selection", e)
	}
	// Even at uint64 exhaustion a previously safely released smaller slot can
	// still be reused; only append is exhausted.
	exhausted := c
	exhausted.Next = ^uint64(0)
	if _, e = evm.SelectNonce(exhausted, 7, 7, &s); e != nil {
		t.Fatal("high water blocked valid reuse", e)
	}
	if _, e = evm.SelectNonce(exhausted, 7, 7, nil); e != core.ErrInvalidTransition {
		t.Fatal("append wrapped")
	}
	if _, e = evm.SelectNonce(c, 7, 8, &s); e != core.ErrVersionConflict {
		t.Fatal("pending conflict overwritten")
	}
	if _, e = evm.SelectNonce(c, 8, 8, &s); e != core.ErrInvalidTransition {
		t.Fatal("consumed nonce reused")
	}
	for _, edit := range []func(*evm.NonceSlot){func(s *evm.NonceSlot) { s.State = evm.NonceReserved }, func(s *evm.NonceSlot) { s.Generation = 0 }, func(s *evm.NonceSlot) { s.Account.Environment = "other" }, func(s *evm.NonceSlot) { s.Version = 0 }} {
		bad := s
		edit(&bad)
		if _, e := evm.SelectNonce(c, 7, 7, &bad); e == nil {
			t.Fatal("invalid reusable slot")
		}
	}
	s.Generation = core.StateVersion(core.MaxVersion)
	s.Version = s.Generation
	if _, e = evm.SelectNonce(c, 7, 7, &s); e != core.ErrInvalidTransition {
		t.Fatal("generation wrapped")
	}
}
func FuzzNonceSlotSelection(f *testing.F) {
	f.Add(uint64(7), uint64(9), uint64(7), uint64(7), uint64(1))
	f.Add(uint64(1<<63+7), ^uint64(0), uint64(0), uint64(0), uint64(1))
	f.Fuzz(func(t *testing.T, hole, high, confirmed, pending, gen uint64) {
		n, e := evm.NewNonce(hole)
		if e != nil {
			return
		}
		s := evm.NonceSlot{Account: nonceAccount(), Nonce: n, State: evm.NonceReusable, Lease: evm.NonceLeaseRef{Wallet: core.WalletRef{InstanceID: "instance", WalletID: "wallet"}, RequestID: "old"}, Generation: core.StateVersion(gen), Version: core.StateVersion(gen)}
		c := evm.NonceCursor{Account: s.Account, Next: high, Version: 1}
		got, e := evm.SelectNonce(c, confirmed, pending, &s)
		if e == nil {
			if hole >= high || hole < confirmed || hole < pending || gen == 0 || gen >= core.MaxVersion || !got.Reuse || got.Generation != core.StateVersion(gen+1) || got.Cursor.Next != high || got.Nonce != n {
				t.Fatal("unsafe slot selection")
			}
		}
	})
}
