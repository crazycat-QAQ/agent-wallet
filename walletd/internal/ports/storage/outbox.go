package storage

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"time"
)

type DeliveryRow struct {
	ID          int64
	Envelope    outbox.Envelope
	Destination string
}
type OutboxRepository interface {
	ReceivedPage(context.Context, core.WalletRef, int64, int) ([]DeliveryRow, error)
	DueWallets(context.Context, core.InstanceID, core.NodeRole, outbox.Destination, string, time.Time, int) ([]core.WalletID, error)
	ClaimDestination(context.Context, audit.Chain, outbox.Destination, string, time.Time, time.Time, int) ([]outbox.Item, error)
	Accept(context.Context, core.WalletRef, outbox.Destination, outbox.Envelope) error
	Received(context.Context, core.WalletRef, outbox.Ref) (outbox.Envelope, error)
	Enqueue(context.Context, audit.Chain, string, []outbox.Destination, time.Time) error
	Get(context.Context, outbox.Ref) (outbox.Item, error)
	ClaimBatch(context.Context, audit.Chain, string, time.Time, time.Time, int) ([]outbox.Item, error)
	MarkDelivered(context.Context, outbox.Claim, time.Time) error
	MarkRetry(context.Context, outbox.Claim, time.Time, time.Time, outbox.RetryReason) error
}
