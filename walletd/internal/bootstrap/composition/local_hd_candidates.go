package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
)

// Fixed internal composition; deliberately installs no command/API route.
func newLocalHDCandidates(runtime *keyruntime.KeyRuntime) (*wallet.LocalHDCandidates, error) {
	access, err := keyruntime.NewWalletCreationRuntime(runtime, newEnvelopeCipher())
	if err != nil {
		return nil, err
	}
	return wallet.NewLocalHDCandidates(access, newMnemonicGenerator(), newMnemonicMaterialImporter(), localhd.RootDeriver{})
}
