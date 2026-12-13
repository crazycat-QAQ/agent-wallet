package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// This immutable receipt shares the wrapper transaction. It never accepts a
// credential/handle, and a failed read returns no partial record.
type PasswordChangeRepository interface {
	CleanupComplete(context.Context, secretmodel.SecretScope, domaincore.OperationID) (bool, error)
	Create(context.Context, secretmodel.PasswordChangeRecord) error
	Get(context.Context, secretmodel.SecretScope, domaincore.OperationID) (secretmodel.PasswordChangeRecord, error)
}
