package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// WalletKeyService is an internal use-case boundary, never an API/Repository
// DTO. It owns crypto orchestration and short-lived handle references. Raw WDK
// material never crosses a storage port. Instance operations are separate.
type WalletKeyService interface {
	// Create generates an independent random WDK v1 and persists only its
	// wrapper. It neither creates wallet metadata nor unlocks it. Duplicate
	// creation fails without replacing the WDK. Missing WDKs in later wallet
	// states must not be regenerated. CommitUnknown returns no result
	// and requires reconciliation, not blind regeneration/retry.
	Create(ctx context.Context, ref domaincore.WalletRef, req secretmodel.WalletKeyProtectionRequest) (secretmodel.WalletKeyEnvelope, error)
	// Open borrows existing authorized cached material, never reuses a password
	// or unwraps with an old lease. Missing access/cache fails locked. Caller
	// must Destroy the handle; cancellation, expiry or revocation also closes it.
	Open(ctx context.Context, ref domaincore.WalletRef, lease secretmodel.WalletUnlockLease) (secretmodel.WalletKeyHandle, error)
}
