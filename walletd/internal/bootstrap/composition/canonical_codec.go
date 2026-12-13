package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

// Fixed dependency for the upcoming identity/authentication services. Providing
// the factory does not activate init/run, HTTP routes or any signing capability.
func newCanonicalCodec() (protocolports.CanonicalCodec, error) {
	c, err := canonicalcbor.New()
	if err != nil {
		return nil, err
	}
	return c, nil
}
