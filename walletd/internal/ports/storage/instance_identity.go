package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Transaction-bound immutable bootstrap records. The service atomically creates
// Identity with both encrypted secrets, INITIALIZED metadata and SUCCEEDED op.
// Repositories perform shape/scope checks, never cryptographic verification.
type InstanceIdentityRepository interface {
	CreateBinding(context.Context, identitymodel.InstanceInitBinding) error
	GetBinding(context.Context, domaincore.InstanceID) (identitymodel.InstanceInitBinding, error)
	CreateIdentity(context.Context, identitymodel.InstanceIdentityRecord) error
	GetIdentity(context.Context, domaincore.InstanceID) (identitymodel.InstanceIdentityRecord, error)
}
