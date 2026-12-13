package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Internal key-preparation stage only. The protected init workflow
// supplies stable IDs and public parameters, registers Owner/Device identity,
// and completes the SAME operation. This stage alone does not establish identity.
func NewInstanceInitializer(store storageports.UnitOfWork) (*keyruntime.InstanceInitialization, error) {
	return keyruntime.NewInstanceInitializer(store, newEntropySource(), newKeyProtectorRegistry())
}
