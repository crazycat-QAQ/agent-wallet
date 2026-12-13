package composition

import (
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"time"
)

func newMPCAddressDerivation(r *keyruntime.KeyRuntime) (*address.Allocation, error) {
	profiles, e := newChainValidationCatalog()
	if e != nil {
		return nil, e
	}
	caps := evm.MPCKeyCapabilities()
	prefix := evm.MPCAllocationPrefix()
	access, e := keyruntime.NewMPCAddressRuntime(r, newEnvelopeCipher(), prefix, tauruscmp.DerivePublic)
	if e != nil {
		return nil, e
	}
	return address.NewMPCDerivation(access, profiles, caps, evmadapter.AllocationAddressCodec{}, prefix, time.Now)
}

// Internal service only; no unauthenticated route, RPC, policy or CanSign grant.
func newAddressDerivation(runtime *keyruntime.KeyRuntime) (*address.Allocation, error) {
	access, e := keyruntime.NewAddressDerivationRuntime(runtime, newEnvelopeCipher(), localhd.BIP32Deriver{})
	if e != nil {
		return nil, e
	}
	profiles, e := newChainValidationCatalog()
	if e != nil {
		return nil, e
	}
	return address.NewLocalHDDerivation(access, profiles, localhd.KeyCapabilities(), evmadapter.AllocationAddressCodec{}, evm.DefaultAllocationPrefix(), time.Now)
}
