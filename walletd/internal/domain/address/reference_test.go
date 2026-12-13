package address

import (
	"strings"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestAddressReferenceRequiresCompleteWalletScope(t *testing.T) {
	good := Ref{Wallet: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}, AddressID: "address-1"}
	if good.Validate() != nil {
		t.Fatal("valid ref rejected")
	}
	for _, mutate := range []func(*Ref){func(r *Ref) { r.Wallet.InstanceID = "" }, func(r *Ref) { r.Wallet.WalletID = "" }, func(r *Ref) { r.AddressID = "" }, func(r *Ref) { r.AddressID = strings.Repeat("a", domaincore.MaxIdentifierBytes+1) }, func(r *Ref) { r.AddressID = "../other" }} {
		bad := good
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("partial/ref traversal accepted")
		}
	}
}
