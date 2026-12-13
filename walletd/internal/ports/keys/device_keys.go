package keys

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Internal trusted-use service. Caller authorization and peer/wallet bindings
// belong to later layers. A valid server-issued instance lease with the
// device-audit purpose is required. No password/seed/caller-selected key input.
type DeviceKeyService interface {
	// Open validates persisted identity, decrypts/checks the Device seed, then
	// returns a capability bounded by caller context, lease expiry and 30 seconds.
	// The caller must Destroy it. Runtime Seal/Close also revoke and drain it.
	Open(context.Context, secretmodel.InstanceUnlockLease) (identitymodel.DeviceKeyHandle, error)
}
