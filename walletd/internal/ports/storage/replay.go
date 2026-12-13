package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// All writes join TxPorts. Consume atomically enforces a unique message ID and
// strict consecutive counters (new sessions start at 1). Owner/Recovery advance
// the SAME chain from the original successful initialization, never a lazy reset.
type ReplayRepository interface {
	Get(context.Context, identitymodel.ReplayRef) (identitymodel.ReplayRecord, error)
	Consume(context.Context, identitymodel.ReplayRecord) error
	GetOwnerHead(context.Context, domaincore.InstanceID) (identitymodel.CommandChainHead, error)
	// Only the protected initialization transaction may create genesis. Existing
	// v6 receipts are imported once by migration 0007, not by this method.
	InitializeOwnerChain(context.Context, domaincore.InstanceID) error
}
