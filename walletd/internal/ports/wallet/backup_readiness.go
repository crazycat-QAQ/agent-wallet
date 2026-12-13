package wallet

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Trusted Owner workflow only. Never accepts a caller-supplied "verified" flag.
// No activation/restore/ledger method. Inspect reads a committed checkpoint and
// does not authorize key use; future API authorization is a separate boundary.
type LocalHDBackupReadinessService interface {
	MarkReady(context.Context, walletmodel.LocalHDBackupReadyRequest, walletmodel.LocalHDRecoveryPackage, secretmodel.SecretBytes) (walletmodel.LocalHDBackupReadyResult, error)
	Inspect(context.Context, domaincore.WalletRef, domaincore.OperationID) (walletmodel.LocalHDBackupReadyResult, error)
}
