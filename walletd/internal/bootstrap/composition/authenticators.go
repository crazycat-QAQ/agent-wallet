package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Fixed signature authentication composition; installs no HTTP/Peer route and
// does not replace the transport/replay/authorization pipeline or Unseal gate.
func NewAuthenticators(store storageports.UnitOfWork, id domaincore.InstanceID, cfg startupconfig.Config) (*auth.Authenticators, error) {
	codec, err := canonicalcbor.New()
	if err != nil {
		return nil, err
	}
	signatures, err := identity.New(codec)
	if err != nil {
		return nil, err
	}
	return auth.NewAuthenticators(store, codec, signatures, auth.AuthenticationOptions{InstanceID: id, NodeRole: cfg.NodeRole})
}
