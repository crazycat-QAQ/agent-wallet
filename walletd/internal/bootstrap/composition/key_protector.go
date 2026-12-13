package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"

// Fixed registry advertises only the implemented password protector. No seed,
// password, KDF downgrade or provider credentials are accepted by startup config.
func newKeyProtectorRegistry() password.Registry { return password.Registry{} }
