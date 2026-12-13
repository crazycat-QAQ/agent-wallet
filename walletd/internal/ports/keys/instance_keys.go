package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// InstanceKeyService is an internal use-case boundary, never an API/Repository
// DTO. It owns crypto orchestration and short-lived handle references. Raw IDK
// material never crosses a storage port. Wallet operations are separate.
type InstanceKeyService interface {
	// Create generates an independent random IDK v1 and persists only its
	// wrapper. It neither initializes the instance nor unlocks it. Duplicate
	// creation fails without replacing the IDK. CommitUnknown returns no result
	// and requires reconciliation, not blind regeneration/retry.
	Create(ctx context.Context, id domaincore.InstanceID, req secretmodel.InstanceKeyProtectionRequest) (secretmodel.InstanceKeyEnvelope, error)
	// Open borrows existing authorized cached material, never reuses a password
	// or unwraps with an old lease. Missing access/cache fails sealed. Caller
	// must Destroy the handle; cancellation, expiry or revocation also closes it.
	Open(ctx context.Context, id domaincore.InstanceID, lease secretmodel.InstanceUnlockLease) (secretmodel.InstanceKeyHandle, error)
}
