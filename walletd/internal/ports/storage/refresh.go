package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type RefreshOperation struct {
	Grant      p.OwnerRequest
	Descriptor m.Descriptor
	Creation   core.OperationID
	Statements [6]m.RefreshStatement
}
type ArchivedConfig struct{ Config identity.MessageDigest }
type RefreshRepository interface {
	Archived(context.Context, core.WalletRef, ArchivedConfig) (m.Record, wallet.CreationMaterial, error)
	Create(context.Context, RefreshOperation) error
	Get(context.Context, string) (RefreshOperation, error)
	Pending(context.Context, string, int) ([]string, error)
	Locked(context.Context, core.WalletRef) (bool, error)
	SavePacket(context.Context, string, wallet.ConfigBackup) error
	Packet(context.Context, string) (wallet.ConfigBackup, error)
	Append(context.Context, string, m.RefreshStatement) error
}
