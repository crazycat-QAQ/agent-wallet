package policy

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// ActivationObserver records trusted application facts inside the activation
// UOW. Retried receipts must already contain those facts; no repair-after-commit.
type ActivationObserver interface {
	RecordPolicyActivation(context.Context, storage.TxPorts, model.ActivationRecord) error
	CheckPolicyActivation(context.Context, storage.TxPorts, model.ActivationRecord) error
}
