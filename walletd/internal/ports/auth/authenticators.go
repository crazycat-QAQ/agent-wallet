package auth

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Public credential lookup + signature authentication for DIRECT requests to
// the configured instance. Output is immutable and bound to the signed resource,
// domain, body commitment and request. Every failure returns a nil principal.
// Recovery keeps Owner identity and its distinct message domain.
//
// Call only after strict transport decoding. The handler must still verify
// transport identity, actual route/body, replay, API permissions and Wallet/Peer
// binding before side effects. Authentication consumes no sequence/idempotency
// state and does not issue a lease or unlock a key. Forwarded original proofs
// need the later confirmed cross-instance binding workflow; no allow-foreign flag.
type AgentAuthenticator interface {
	VerifyAgentRequest(context.Context, identitymodel.SignedAgentRequest) (identitymodel.PrincipalContext, error)
}

type OwnerAuthenticator interface {
	VerifyOwnerCommand(context.Context, identitymodel.SignedOwnerCommand) (identitymodel.PrincipalContext, error)
	VerifyRecoveryCommand(context.Context, identitymodel.SignedRecoveryCommand) (identitymodel.PrincipalContext, error)
}

type PeerAuthenticator interface {
	VerifyPeerEnvelope(context.Context, identitymodel.SignedPeerEnvelope) (identitymodel.PrincipalContext, error)
}
