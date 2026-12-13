package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Fixed production composition. The init/run workflow owns its lifecycle;
// runtime starts sealed and no public route is installed by this factory.
func NewKeyRuntime(store storageports.UnitOfWork, id domaincore.InstanceID, cfg startupconfig.Config) (*keyruntime.KeyRuntime, error) {
	codec, err := canonicalcbor.New()
	if err != nil {
		return nil, err
	}
	signatures, err := identity.New(codec)
	if err != nil {
		return nil, err
	}
	return keyruntime.NewIdentityKeyRuntime(store, newEntropySource(), newPurposeKeyDeriver(), newKeyProtectorRegistry(), newEnvelopeCipher(), codec, signatures, keyruntime.KeyRuntimeOptions{InstanceID: id, InstanceLimits: cfg.InstanceLeaseLimits, WalletLimits: cfg.WalletLeaseLimits}, cfg.NodeRole)
}
