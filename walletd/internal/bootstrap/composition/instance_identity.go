package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only the protected init command may call this. It does not activate
// runtime routes or expose Owner key selection through the Agent interface.
func NewInstanceIdentityInitializer(store storageports.UnitOfWork) (*keyruntime.InstanceIdentityInitialization, error) {
	codec, err := canonicalcbor.New()
	if err != nil {
		return nil, err
	}
	signatures, err := identity.New(codec)
	if err != nil {
		return nil, err
	}
	return keyruntime.NewInstanceIdentityInitializer(store, newEntropySource(), newPurposeKeyDeriver(), newKeyProtectorRegistry(), newEnvelopeCipher(), codec, codec, signatures)
}
