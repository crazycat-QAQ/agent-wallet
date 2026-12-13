package evm

import wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"

// MPC v1 allocates non-hardened children below this fixed branch.
func MPCAllocationPrefix() wallet.DerivationPath {
	p, _ := wallet.ParseDerivationPath("m/0")
	return p
}

// DefaultAllocationPrefix is the trusted Local HD EVM branch.
func DefaultAllocationPrefix() wallet.DerivationPath {
	p, _ := wallet.ParseDerivationPath("m/44'/60'/0'/0")
	return p
}
