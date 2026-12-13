package auth

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// APIAuthorizer checks current identity, an exact server-selected action/body
// type and actual target resource, including every idempotent retry. It returns
// no transferable permission/token and consumes no replay or business state.
// Success is a point-in-time API eligibility check, not body-hash verification,
// transport/Peer binding, transaction-object ownership, readiness or Policy.
// Handlers must authorize before ReplayGuard.Execute (not only in its optional
// effect). Sensitive use cases still recheck identity and their final gates.
type APIAuthorizer interface {
	Authorize(context.Context, identitymodel.PrincipalContext, identitymodel.APIAction, identitymodel.MessageResource) error
}
