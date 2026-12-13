package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
)

// Fixed internal composition. No caller-supplied verifier, API, activation or
// remote store; all dependencies use the SAME runtime and transaction provider.
func newLocalHDBackupReadiness(runtime *keyruntime.KeyRuntime) (*wallet.LocalHDBackupReadiness, error) {
	access, err := keyruntime.NewBackupReadinessRuntime(runtime)
	if err != nil {
		return nil, err
	}
	backups, err := newLocalHDBackups(runtime)
	if err != nil {
		return nil, err
	}
	return wallet.NewLocalHDBackupReadiness(access, backups)
}
