package storage

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Password changes are allowed while normally locked, but do not bypass
// recovery/terminal/refresh restrictions. No active unlock lease is required.
func (w WalletMetadata) ValidatePasswordChange() error {
	if err := w.Validate(); err != nil {
		return err
	}
	if w.State == domaincore.WalletLocked {
		return nil
	}
	return w.ValidateKeyAccess()
}
