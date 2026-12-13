package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
)

// Internal only: installing this service does not register a derivation/signing
// route, advertise a complete KeyBackend, or bypass later authorization gates.
func newLocalHDDerivation(runtime *keyruntime.KeyRuntime) (*wallet.LocalHDDerivation, error) {
	deriver := localhd.BIP32Deriver{}
	access, err := keyruntime.NewWalletDerivationRuntime(runtime, newEnvelopeCipher(), deriver)
	if err != nil {
		return nil, err
	}
	return wallet.NewLocalHDDerivation(access, deriver)
}
