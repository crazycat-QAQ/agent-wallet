package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Fixed internal composition. No request may replace the action catalog, trust
// root, clock or node role. HTTP/Peer route registration remains a later step.
func NewAPIAuthorizer(store storageports.UnitOfWork, id domaincore.InstanceID, cfg startupconfig.Config) (*auth.APIAuthorizer, error) {
	return auth.NewAPIAuthorizer(store, auth.AuthenticationOptions{InstanceID: id, NodeRole: cfg.NodeRole})
}
