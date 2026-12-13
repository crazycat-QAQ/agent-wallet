package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Internal, locked service. No runtime crypto/access injection and no init/run
// activation. Use NewKeyRuntime for the composed Locker/cache lifecycle.
func newWalletKeyService(store storageports.UnitOfWork) (*keyruntime.WalletKeys, error) {
	return keyruntime.NewWalletKeyService(store, newEntropySource(), newPurposeKeyDeriver(), newKeyProtectorRegistry())
}
