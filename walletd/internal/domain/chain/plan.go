package chain

import domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// PlanBinding commits public identity/reference facts. It is not proof of
// address ownership, key existence, registration, unlock or authorization.
// Path is opaque here; the selected chain parses its declared scheme.
type PlanBinding struct {
	Selection        Selection
	Wallet           domaincore.WalletRef
	AddressID        string
	KeyRef           string
	BackendID        string
	DerivationScheme string
	DerivationPath   string
	RootIdentityHash [32]byte
}

func (b PlanBinding) Validate() error {
	if b.Selection.Validate() != nil || b.Wallet.Validate() != nil ||
		!domaincore.ValidToken(b.AddressID, domaincore.MaxIdentifierBytes) ||
		!domaincore.ValidToken(b.KeyRef, domaincore.MaxIdentifierBytes) ||
		!ValidProtocolID(b.BackendID) || !ValidProtocolID(b.DerivationScheme) || b.RootIdentityHash == [32]byte{} {
		return domaincore.ErrInvalidArgument
	}
	if b.DerivationScheme == "none" {
		if b.DerivationPath != "" {
			return domaincore.ErrInvalidArgument
		}
	} else if (DerivationRequest{Scheme: b.DerivationScheme, Path: b.DerivationPath}).Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// PlanHash is a business-plan commitment, not a chain signing digest/TxHash.
type PlanHash [32]byte
