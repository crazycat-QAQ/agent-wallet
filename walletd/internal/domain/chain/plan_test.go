package chain

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"testing"
)

func TestPlanBindingDoesNotImposeEVMPathOrNumericReference(t *testing.T) {
	b := PlanBinding{Selection: Selection{Chain: Ref{Namespace: "example", Reference: "Genesis_A"}, Profile: ProfileRef{ID: "test/other/v1", RulesVersion: 7}}, Wallet: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, AddressID: "address", KeyRef: "key", BackendID: "test/other/v1", DerivationScheme: "test/path/v1", DerivationPath: "opaque:child-1", RootIdentityHash: [32]byte{1}}
	if b.Validate() != nil {
		t.Fatal("public binding coupled to EVM")
	}
	b.DerivationPath = ""
	if b.Validate() == nil {
		t.Fatal("missing path accepted")
	}
	b.DerivationScheme = "none"
	if b.Validate() != nil {
		t.Fatal("generic binding forced a derivation path on nonderiving keys")
	}
	b.DerivationPath = "fake-path"
	if b.Validate() == nil {
		t.Fatal("none scheme accepted fake path")
	}
}
