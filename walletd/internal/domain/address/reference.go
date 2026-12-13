package address

import domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// Ref is a reference to a server-owned address record, not an arbitrary From
// address, derivation path or proof of ownership. Storage resolution in later
// items must recheck chain, wallet/key binding and current permission.
type Ref struct {
	Wallet    domaincore.WalletRef
	AddressID string
}

func (r Ref) Validate() error {
	if r.Wallet.Validate() != nil || !domaincore.ValidToken(r.AddressID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
