package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"

// newEntropySource is the fixed construction path for upcoming crypto services.
// Returning a concrete type and accepting no dependency/seed prevents test
// readers from being supplied to this production factory. Services may receive
// the ports.EntropySource interface for their own unit tests. init/run remain
// placeholders until those services and authentication are implemented.
func newEntropySource() entropy.System { return entropy.System{} }
