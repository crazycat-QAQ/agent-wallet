package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
)

// Internal only. No Owner credential/recovery key is stored here, no Agent route
// or automatic activation is registered, and both providers share ONE runtime.
func newLocalHDBackups(runtime *keyruntime.KeyRuntime) (*wallet.LocalHDBackups, error) {
	backup, err := keyruntime.NewWalletBackupRuntime(runtime, newEnvelopeCipher())
	if err != nil {
		return nil, err
	}
	creation, err := keyruntime.NewWalletCreationRuntime(runtime, newEnvelopeCipher())
	if err != nil {
		return nil, err
	}
	return wallet.NewLocalHDBackups(backup, creation, localhd.SeedRecoveryPackageCodec{}, newMnemonicCodec(), newMnemonicMaterialImporter(), localhd.RootDeriver{})
}
