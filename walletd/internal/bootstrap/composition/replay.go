package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Internal transactional composition only; no externally callable route is
// installed before API authorization, binding and typed use cases are ready.
func NewReplayGuard(store storageports.UnitOfWork, id domaincore.InstanceID, cfg startupconfig.Config) (*auth.ReplayGuard, error) {
	return auth.NewReplayGuard(store, auth.AuthenticationOptions{InstanceID: id, NodeRole: cfg.NodeRole})
}
