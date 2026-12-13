package tauruscmp

import (
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func TestPublicMPCDerivationMatchesLocalChildShare(t *testing.T) {
	c := context.Background()
	configs := publicConfigs(t)
	prefix, _ := wallet.ParseDerivationPath("m/0")
	path, _ := wallet.ParseDerivationPath("m/0/7")
	var common [33]byte
	for i, root := range configs {
		s := testScope()
		if i == 1 {
			s.Role = "policy"
		}
		blob, info, e := encodeConfig(c, s, root)
		if e != nil {
			t.Fatal(e)
		}
		defer blob.Destroy()
		pub, e := DerivePublic(c, s, blob, info.ConfigID, prefix, path)
		if e != nil {
			t.Fatal(e)
		}
		child, e := root.DeriveBIP32(0)
		if e != nil {
			t.Fatal(e)
		}
		child, e = child.DeriveBIP32(7)
		if e != nil {
			t.Fatal(e)
		}
		own, e := compressed(child.PublicPoint())
		if e != nil || own != pub || i == 1 && pub != common {
			t.Fatal("public/private derivation mismatch", e)
		}
		common = pub
		for _, v := range []string{"m", "m/9/7", "m/0/7'", "m/0/7/0"} {
			bad, _ := wallet.ParseDerivationPath(v)
			if _, e := DerivePublic(c, s, blob, info.ConfigID, prefix, bad); e == nil {
				t.Fatal("unapproved path", v)
			}
		}
		if rootPub, _ := compressed(root.PublicPoint()); rootPub != info.RootPublicKey {
			t.Fatal("root changed")
		}
	}
}
