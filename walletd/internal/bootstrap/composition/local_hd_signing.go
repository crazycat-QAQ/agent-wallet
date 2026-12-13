package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
)

// Explicitly unavailable; no API/command, test fixture, enabled capability or
// request-controlled dependency is installed by production composition.
func newLocalHDSigning(runtime *keyruntime.KeyRuntime) (*signing.LocalHD, error) {
	access, err := keyruntime.NewSigningRuntime(runtime, newEnvelopeCipher(), localhd.BIP32Deriver{})
	if err != nil {
		return nil, err
	}
	return signing.NewUnavailableLocalHD(access)
}
