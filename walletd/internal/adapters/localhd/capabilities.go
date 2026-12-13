package localhd

import (
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domainwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// KeyCapabilities declares the fixed, tested algorithm/derivation formats.
// It is not a KeyBackend instance, enabled route, key lookup or signing grant.
// It intentionally does not import EVM or copy a chain's requested capabilities.
func KeyCapabilities() domainchain.KeyCapabilities {
	return domainchain.KeyCapabilities{
		BackendID: domainwallet.LocalHDBackendID,
		Signing: domainchain.SigningProfile{
			Algorithm: "ecdsa/secp256k1", Curve: domainwallet.LocalHDCurve,
			PublicKeyEncoding: "sec1/compressed", SignatureEncoding: "rsv65/low-s/recovery-0-1",
			MessageEncoding: "prehashed-32",
		},
		DerivationScheme: "bip32/secp256k1/v1", DerivesHardened: true, DerivesNonHardened: true,
	}
}
