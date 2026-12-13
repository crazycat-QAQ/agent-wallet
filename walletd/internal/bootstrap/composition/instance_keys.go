package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Internal, sealed service. No runtime crypto/access injection and no init/run
// activation. Use NewKeyRuntime for the composed Locker/cache lifecycle.
func newInstanceKeyService(store storageports.UnitOfWork) (*keyruntime.InstanceKeys, error) {
	return keyruntime.NewInstanceKeyService(store, newEntropySource(), newPurposeKeyDeriver(), newKeyProtectorRegistry())
}
