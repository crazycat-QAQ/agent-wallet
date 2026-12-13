package keys

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Trusted bootstrap only; never expose as an unauthenticated registration API.
// Initialize resumes the same operation, authenticates password and Owner proof
// on every call, and returns public identity only after a known commit. It never
// issues a lease, caches keys, or registers routes. Password remains caller-owned.
type InstanceIdentityInitializer interface {
	Initialize(context.Context, identitymodel.InstanceIdentityInitRequest) (identitymodel.InstanceIdentityInitResult, error)
}
