package recovery

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
)

// StateBackup is reserved for a future authenticated state-snapshot provider.
// No implementation is registered and no signer can be activated through it.
type StateBackup interface {
	SnapshotHead(context.Context, core.WalletRef) (model.TrustedJournalHead, error)
}
