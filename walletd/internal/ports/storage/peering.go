package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	storemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"time"
)

type PeeringRepository interface {
	PendingQuotaMirrors(context.Context, core.InstanceID, string, uint32) ([]peering.SignedRecord, error)
	PendingSignReceipts(context.Context, core.InstanceID, string, uint32) ([]peering.SignedRecord, error)
	LockWallet(context.Context, core.WalletRef, core.StateVersion, time.Time) (storemodel.WalletMetadata, error)
	Get(context.Context, core.InstanceID, peering.Kind, string) (peering.SignedRecord, error)
	History(context.Context, core.InstanceID, peering.Kind, string) ([]peering.SignedRecord, error)
	GetVersion(context.Context, core.InstanceID, peering.Kind, string, core.StateVersion) (peering.SignedRecord, error)
	Append(context.Context, peering.Head, peering.SignedRecord) error
	List(context.Context, core.InstanceID, peering.Kind, string, uint32) ([]peering.SignedRecord, error)
	Receipt(context.Context, core.InstanceID, core.InstanceID, string) (peering.RequestReceipt, error)
	Consume(context.Context, peering.RequestReceipt) error
}
