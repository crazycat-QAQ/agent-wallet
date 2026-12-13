package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"

// Fixed construction path for later KeyServices. No runtime crypto profile or
// HKDF parameter overrides; init/run are not activated by adding this factory.
func newPurposeKeyDeriver() keyderivation.HKDFSHA256 { return keyderivation.HKDFSHA256{} }
