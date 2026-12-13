package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func NewInitialCredentialRegistrar(store storageports.UnitOfWork) (*keyruntime.InitialCredentials, error) {
	codec, err := canonicalcbor.New()
	if err != nil {
		return nil, err
	}
	signatures, err := identity.New(codec)
	if err != nil {
		return nil, err
	}
	return keyruntime.NewInitialCredentialRegistrar(store, codec, signatures)
}
