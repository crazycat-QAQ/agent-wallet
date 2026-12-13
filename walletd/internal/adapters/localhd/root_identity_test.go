package localhd

import (
	"context"
	"errors"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
	"testing"
)

func TestOfficialRootIdentityAdapter(t *testing.T) {
	for _, vectors := range hdvectors.BIP39(t) {
		for _, v := range vectors {
			seed, e := secretmodel.NewSecretBytes(decodePublicHex(t, v.SeedHex))
			if e != nil {
				t.Fatal(e)
			}
			got, e := (RootDeriver{}).RootIdentity(context.Background(), seed)
			seed.Destroy()
			if e != nil {
				t.Fatal(e)
			}
			answer, e := hdkeychain.NewKeyFromString(v.RootXPrv)
			if e != nil {
				t.Fatal(e)
			}
			public, e := answer.ECPubKey()
			if e != nil {
				answer.Zero()
				t.Fatal(e)
			}
			var want walletmodel.LocalHDRootIdentity
			want.Curve = walletmodel.LocalHDCurve
			copy(want.PublicKey[:], public.SerializeCompressed())
			copy(want.ChainCode[:], answer.ChainCode())
			answer.Zero()
			if got != want || got.Validate() != nil {
				t.Fatal("root adapter differs from immutable official root")
			}
		}
	}
}

func TestRootIdentityRejectsBadSeedAndContext(t *testing.T) {
	for _, n := range []int{1, 16, 32, 63, 65} {
		seed, e := secretmodel.NewSecretBytes(make([]byte, n))
		if e != nil {
			t.Fatal(e)
		}
		got, e := (RootDeriver{}).RootIdentity(context.Background(), seed)
		seed.Destroy()
		if !errors.Is(e, domaincore.ErrInvalidArgument) || got != (walletmodel.LocalHDRootIdentity{}) {
			t.Fatal("root adapter accepted unsupported seed")
		}
	}
	seed, e := secretmodel.NewSecretBytes(make([]byte, 64))
	if e != nil {
		t.Fatal(e)
	}
	defer seed.Destroy()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, e := (RootDeriver{}).RootIdentity(ctx, seed)
	if !errors.Is(e, context.Canceled) || got != (walletmodel.LocalHDRootIdentity{}) {
		t.Fatal("cancelled root derivation succeeded")
	}
	got, e = (RootDeriver{}).RootIdentity(nil, seed)
	if !errors.Is(e, domaincore.ErrInvalidArgument) || got != (walletmodel.LocalHDRootIdentity{}) {
		t.Fatal("nil context accepted")
	}
	seed.Destroy()
	got, e = (RootDeriver{}).RootIdentity(context.Background(), seed)
	if !errors.Is(e, domaincore.ErrSecretDestroyed) || got != (walletmodel.LocalHDRootIdentity{}) {
		t.Fatal("destroyed seed accepted")
	}
}
