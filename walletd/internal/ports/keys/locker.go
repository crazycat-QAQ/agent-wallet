package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Internal trusted-use ports. The future API must authenticate/authorize the
// caller and resolve allowed purposes before invoking them. No HTTP/CLI route is
// enabled by these ports. Only password protection is implemented.
type InstanceLocker interface {
	// ValidatePolicy checks runtime limits before committing the Owner command.
	ValidatePolicy(secretmodel.UnlockPolicy) error
	Unseal(context.Context, domaincore.InstanceID, secretmodel.UnlockRequest) (secretmodel.InstanceUnlockLease, error)
	// Seal revokes instance AND wallet grants and cancels pending unlocks.
	// It waits for existing borrows to unwind, bounded by ctx. A timeout does
	// not undo revocation. Synchronous Argon2 already running cannot be stopped;
	// its pending attempt cannot publish, and clears plaintext when it returns.
	Seal(context.Context, domaincore.InstanceID) error
	Status(context.Context, domaincore.InstanceID) (secretmodel.LockStatus, error)
}

type WalletLocker interface {
	// ValidatePolicy checks runtime limits before committing the Owner command.
	ValidatePolicy(secretmodel.UnlockPolicy) error
	// Unlock requires an unsealed instance, affects only this wallet, and may
	// shorten expiry to the current instance grant. Failed credentials leave an
	// existing grant intact; successful reauthentication replaces it.
	Unlock(context.Context, domaincore.WalletRef, secretmodel.UnlockRequest) (secretmodel.WalletUnlockLease, error)
	// Lock also serves as the revocation boundary BEFORE recovery/state changes.
	// It does not mutate durable wallet metadata; state workflows own that CAS.
	Lock(context.Context, domaincore.WalletRef) error
	Status(context.Context, domaincore.WalletRef) (secretmodel.LockStatus, error)
}
