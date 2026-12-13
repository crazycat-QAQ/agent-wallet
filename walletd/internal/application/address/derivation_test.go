package address_test

import (
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
	"time"
)

// A non-nil interface whose methods panic if called: constructing/validating
// policy must not request Seed access, a lease, or a storage transaction.
type unopenedRuntime struct{ address.Runtime }

func TestAddressPolicyCapabilitiesFailBeforePrivateWork(t *testing.T) {
	profiles, e := chainapp.NewCatalog(evmadapter.Validator{})
	if e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*chain.KeyCapabilities){func(c *chain.KeyCapabilities) { c.Signing.Curve = "other" }, func(c *chain.KeyCapabilities) { c.BackendID = "mpc/other/v1" }, func(c *chain.KeyCapabilities) { c.DerivesHardened = false }, func(c *chain.KeyCapabilities) { c.DerivesNonHardened = false }, func(c *chain.KeyCapabilities) { c.DerivationScheme = "none" }} {
		caps := localhd.KeyCapabilities()
		edit(&caps)
		s, e := address.NewLocalHDDerivation(unopenedRuntime{}, profiles, caps, evmadapter.AllocationAddressCodec{}, evm.DefaultAllocationPrefix(), time.Now)
		if e == nil || s != nil {
			t.Fatal("incompatible capability accepted")
		}
	}
	// A trusted alternate prefix is supported; it is not a request field or
	// hardcoded in the general BIP-32 parser.
	prefix, e := wallet.ParseDerivationPath("m/44'/60'/7'/1")
	if e != nil {
		t.Fatal(e)
	}
	s, e := address.NewLocalHDDerivation(unopenedRuntime{}, profiles, localhd.KeyCapabilities(), evmadapter.AllocationAddressCodec{}, prefix, time.Now)
	if e != nil || s == nil {
		t.Fatal("explicit EVM prefix rejected", e)
	}
}
