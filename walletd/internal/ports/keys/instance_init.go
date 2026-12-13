package keys

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// InstanceInitializer is a trusted bootstrap use case, not a public init route.
// It accepts stable IDs chosen by the caller; retry never invents a new instance.
// One reserved idempotency slot per instance preserves the ORIGINAL OperationID
// even if a retry proposes another one. Its digest covers only public parameters.
// Existing key-ready retries must authenticate the supplied password by unwrap;
// they do not rewrap, overwrite, issue a lease, or finish identity initialization.
type InstanceInitializer interface {
	Prepare(ctx context.Context, req identitymodel.InstanceInitRequest) (identitymodel.InstanceInitResult, error)
	// Inspect is read-only structural progress, not credential authentication.
	// After CommitUnknown inspect/retry with the same parameters. NotFound is
	// only a snapshot; no mutation is automatically retried by this service.
	Inspect(ctx context.Context, id domaincore.InstanceID) (identitymodel.InstanceInitResult, error)
}
