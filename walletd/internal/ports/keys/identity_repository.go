package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Explicit compatibility/bootstrap step for an existing initialized v5 store.
// Imports only its verified initial PUBLIC identity, in one atomic transaction.
// An immutable marker prevents recreating missing/revoked credentials on retry.
// It does not unwrap keys, issue leases, create Agents or authenticate callers.
type InitialCredentialRegistrar interface {
	Ensure(context.Context, domaincore.InstanceID) error
}
