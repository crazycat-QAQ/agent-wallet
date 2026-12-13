package address

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
)

func scopeFixture() Scope {
	p, _ := wallet.ParseDerivationPath("m/44'/60'/0'/0")
	return Scope{Wallet: core.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, Selection: chain.Selection{Chain: chain.Ref{Namespace: "eip155", Reference: "1"}, Profile: chain.ProfileRef{ID: "evm/eip1559/v1", RulesVersion: 1}}, KeyRef: "root-1", RootIdentityHash: [32]byte{1}, BackendID: wallet.LocalHDBackendID, Scheme: "bip32/secp256k1/v1", Prefix: p}
}
func TestAllocationScopeCommitsEveryStableField(t *testing.T) {
	base := scopeFixture()
	h, e := base.Hash()
	if e != nil {
		t.Fatal(e)
	}
	edits := []func(*Scope){func(s *Scope) { s.Wallet.InstanceID = "instance-2" }, func(s *Scope) { s.Wallet.WalletID = "wallet-2" }, func(s *Scope) { s.Selection.Chain.Namespace = "other" }, func(s *Scope) { s.Selection.Chain.Reference = "2" }, func(s *Scope) { s.Selection.Profile.ID = "evm/other/v1" }, func(s *Scope) { s.Selection.Profile.RulesVersion++ }, func(s *Scope) { s.KeyRef = "root-2" }, func(s *Scope) { s.RootIdentityHash[31]++ }, func(s *Scope) { s.BackendID = "other/v1" }, func(s *Scope) { s.Scheme = "other/v1" }, func(s *Scope) { s.Prefix, _ = wallet.ParseDerivationPath("m/44'/60'/1'/0") }}
	for i, edit := range edits {
		v := base
		edit(&v)
		changed, e := v.Hash()
		if e != nil || changed == h {
			t.Fatalf("field %d not committed: %v", i, e)
		}
	}
}
func TestAllocationIndexAndDepthBoundaries(t *testing.T) {
	s := scopeFixture()
	for _, i := range []uint32{0, 1, wallet.MaxDerivationIndex} {
		p, e := s.Path(i)
		if e != nil || p.Depth() != s.Prefix.Depth()+1 {
			t.Fatal("valid child rejected")
		}
	}
	if _, e := s.Path(wallet.HardenedDerivationBit); e == nil {
		t.Fatal("hardened/wrapped index accepted")
	}
	if (Cursor{Scope: s, Next: 1, Version: 0}).Validate() == nil {
		t.Fatal("stale version accepted")
	}
	if (Cursor{Scope: s, Next: uint64(wallet.HardenedDerivationBit), Version: core.StateVersion(wallet.HardenedDerivationBit)}).Validate() != nil {
		t.Fatal("exhausted cursor invalid")
	}
	indices := make([]uint32, wallet.MaxDerivationDepth)
	s.Prefix, _ = wallet.DerivationPathFromIndices(indices)
	if s.Validate() == nil {
		t.Fatal("prefix overflows depth")
	}
}
func FuzzAddressAllocationScope(f *testing.F) {
	f.Add("m/44'/60'/0'/0", uint32(0))
	f.Add("m", uint32(2147483647))
	f.Fuzz(func(t *testing.T, text string, index uint32) {
		p, e := wallet.ParseDerivationPath(text)
		if e != nil {
			return
		}
		s := scopeFixture()
		s.Prefix = p
		child, e := s.Path(index)
		if e != nil {
			return
		}
		indices, e := child.Indices()
		if e != nil || len(indices) != p.Depth()+1 || indices[len(indices)-1] != index || index > wallet.MaxDerivationIndex {
			t.Fatal("invalid child")
		}
		h, e := s.Hash()
		if e != nil || h == ([32]byte{}) {
			t.Fatal("invalid commitment")
		}
	})
}
