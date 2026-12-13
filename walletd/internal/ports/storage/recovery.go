package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

type RecoveryRepository interface {
	SaveCheck(context.Context, core.WalletRef, MaintenanceCheck) error
	Check(context.Context, core.WalletRef, string, string) (MaintenanceCheck, error)
	RecordVerification(context.Context, model.Verification) error
	LatestVerification(context.Context, core.WalletRef, string) (model.Verification, error)
	PutHD(context.Context, core.OperationID, wallet.LocalHDRestoreCandidate) error
	HD(context.Context, core.WalletRef, core.OperationID) (wallet.LocalHDRestoreCandidate, error)
	PutPackage(context.Context, model.Metadata) error
	Package(context.Context, core.WalletRef, string) (model.Metadata, error)
	List(context.Context, core.WalletRef, string, int) ([]model.Metadata, error)
}

// A public observation, never an activation or a signing permission.
type MaintenanceCheck struct {
	Kind, Subject, State string
	CheckedAt            time.Time
	VerifiedAt           string            `json:",omitempty"`
	Locations            map[string]string `json:",omitempty"`
}
