package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

// All writes join Owner Replay/Operation in the caller's UOW. Signed immutable
// checkpoints preserve the original request, both proofs and the previous head.
type PairingRepository interface {
	Get(context.Context, core.InstanceID, string) (pairing.Record, error)
	ByOperation(context.Context, core.OperationRef) (pairing.Record, error)
	Append(context.Context, pairing.Head, pairing.Event) error
	Outstanding(context.Context, core.InstanceID, identity.MessageTime) (uint64, error)
}
