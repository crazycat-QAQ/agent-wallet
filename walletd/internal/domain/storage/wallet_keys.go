package storage

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// A missing WDK can only be created during initial wallet preparation. Never
// regenerate it for an already materialized/active/recovery wallet.
func (w WalletMetadata) ValidateKeyCreate() error {
	if err := w.Validate(); err != nil {
		return err
	}
	if w.State != domaincore.WalletCreatePending {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

// Preparatory workflows need WDK access before activation to encrypt material
// and prepare backups. This state check is not proof of unlock, backup readiness
// or signing authorization; the lease and later business gates are still required.
func (w WalletMetadata) ValidateKeyAccess() error {
	if err := w.Validate(); err != nil {
		return err
	}
	switch w.State {
	case domaincore.WalletCreatePending, domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive:
		return nil
	default:
		return domaincore.ErrInvalidTransition
	}
}
