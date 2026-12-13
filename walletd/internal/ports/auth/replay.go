package auth

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// ReplayEffect is trusted application work: DB writes and a typed, public result
// encoding only. It must use these transaction ports and must not sign, publish,
// send network requests, open another transaction or expose secret response data.
// An error/panic cancels consumption and all writes. External effects require an
// atomic outbox/idempotent workflow in later use cases, not automatic retries.
type ReplayEffect func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error)

type ReplayGuard interface {
	Execute(context.Context, identitymodel.PrincipalContext, identitymodel.ReplayExecution, ReplayEffect) (identitymodel.ReplayResult, error)
}
