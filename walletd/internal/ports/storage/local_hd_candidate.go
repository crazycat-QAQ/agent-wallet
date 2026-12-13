package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Bound to the same UnitOfWork. Creates are immutable, reads zero on failure.
// Unique ownership uses the FULL curve/public-key/chain-code tuple per instance,
// independent of wallet/creation ID. Archival never removes this ownership.
type LocalHDRepository interface {
	// Fail closed on preexisting local-HD metadata without indexed ownership;
	// absence from the new index is not proof that an older wallet is unique.
	CheckRootCoverage(context.Context, domaincore.InstanceID) error
	CreateReservation(context.Context, walletmodel.LocalHDCreation) error
	GetReservation(context.Context, domaincore.InstanceID, domaincore.OperationID) (walletmodel.LocalHDCreation, error)
	CreateRoot(context.Context, walletmodel.LocalHDRootRecord) error
	GetRoot(context.Context, domaincore.WalletRef) (walletmodel.LocalHDRootRecord, error)
	FindRoot(context.Context, domaincore.InstanceID, walletmodel.LocalHDRootIdentity) (walletmodel.LocalHDRootRecord, error)
	// Immutable public evidence only; caller must join the wallet/operation CAS
	// in this same UnitOfWork. The repository does not perform crypto verification.
	CreateBackupVerification(context.Context, walletmodel.LocalHDBackupVerification) error
	GetBackupVerification(context.Context, domaincore.WalletRef) (walletmodel.LocalHDBackupVerification, error)
}
