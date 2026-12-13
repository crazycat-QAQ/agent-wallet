package wallet

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
)

func TestLocalHDDerivationBindingsAreExplicit(t *testing.T) {
	path, e := ParseDerivationPath("m/44'/60'/0'/0/0")
	if e != nil {
		t.Fatal(e)
	}
	ref := domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}
	good := LocalHDDeriveRequest{Root: RootKeyBinding{Ref: ref, KeyRef: "seed-key"}, BackendID: LocalHDBackendID, Path: path, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{1}}}
	if good.Validate() != nil {
		t.Fatal("valid internal request rejected")
	}
	for _, change := range []func(*LocalHDDeriveRequest){func(r *LocalHDDeriveRequest) { r.Root.KeyRef = "" }, func(r *LocalHDDeriveRequest) { r.BackendID = "unknown" }, func(r *LocalHDDeriveRequest) { r.Path = DerivationPath{} }, func(r *LocalHDDeriveRequest) { r.Lease.Token = [32]byte{} }, func(r *LocalHDDeriveRequest) { r.Lease.Ref.WalletID = "other" }} {
		r := good
		change(&r)
		if r.Validate() == nil {
			t.Fatal("invalid binding accepted")
		}
	}
	public := DerivedPublicKey{Root: good.Root, Path: path, Curve: LocalHDCurve, PublicKey: [33]byte{2}}
	if public.Validate() != nil {
		t.Fatal("public shape rejected")
	}
	public.PublicKey[0] = 4
	if public.Validate() == nil {
		t.Fatal("uncompressed public shape accepted")
	}
}
