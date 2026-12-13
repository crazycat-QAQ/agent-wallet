package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// PasswordChanger is a trusted internal application boundary. The future API
// must authenticate/authorize the caller independently. Every mutation verifies
// the old password against the CURRENT stored wrapper, never an unlock lease.
// Success changes only wrapping material/CAS and revokes the target's grants;
// instance changes revoke all wallet grants. Secrets and key generation remain.
// Duplicate operation IDs return AlreadyExists (never reapply a possibly
// different new password); Resolve reads the immutable success receipt instead.
type PasswordChanger interface {
	ChangeInstancePassword(context.Context, domaincore.InstanceID, secretmodel.PasswordChangeRequest) (secretmodel.PasswordChangeResult, error)
	ChangeWalletPassword(context.Context, domaincore.WalletRef, secretmodel.PasswordChangeRequest) (secretmodel.PasswordChangeResult, error)
	// CommitUnknown/activation panic freezes the affected scope until Resolve
	// can confirm the receipt/current wrapper. No automatic retry or unlock.
	// Without a local uncertain attempt, missing receipt returns NotFound,
	// meaning no committed receipt in this snapshot, not proof no request is in flight.
	Resolve(context.Context, secretmodel.SecretScope, domaincore.OperationID) (secretmodel.PasswordChangeResult, error)
}
