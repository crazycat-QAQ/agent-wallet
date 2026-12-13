package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

// Fixed Ed25519 + CanonicalCodec dependency. No keys are generated and no route,
// instance identity, credential store or DeviceKeyHandle is activated here.
func newIdentitySignatures() (protocolports.IdentitySignatures, error) {
	codec, err := newCanonicalCodec()
	if err != nil {
		return nil, err
	}
	adapter, err := identity.New(codec)
	if err != nil {
		return nil, err
	}
	return adapter, nil
}
