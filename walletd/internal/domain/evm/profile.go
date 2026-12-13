package evm

import (
	domainaddress "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

const (
	Namespace        = "eip155"
	ProfileID        = "evm/eip1559/v1"
	RulesVersion     = uint32(1)
	DerivationScheme = "bip32/secp256k1/v1"
)

func MPCKeyCapabilities() domainchain.KeyCapabilities {
	return domainchain.KeyCapabilities{BackendID: domainwallet.MPCBackendID, Signing: Descriptor().Signing, DerivationScheme: DerivationScheme, DerivesNonHardened: true}
}

func Descriptor() domainchain.Descriptor {
	return domainchain.Descriptor{
		Ref:       domainchain.ProfileRef{ID: ProfileID, RulesVersion: RulesVersion},
		Namespace: Namespace,
		Signing: domainchain.SigningProfile{
			Algorithm: "ecdsa/secp256k1", Curve: "secp256k1",
			PublicKeyEncoding: "sec1/compressed", SignatureEncoding: "rsv65/low-s/recovery-0-1",
			MessageEncoding: "prehashed-32",
		},
		DerivationScheme: DerivationScheme,
	}
}

// Shape only: the network must also be explicitly configured and authorized.
func ValidateChain(ref domainchain.Ref) error {
	if ref.Validate() != nil || ref.Namespace != Namespace {
		return domaincore.ErrInvalidArgument
	}
	id, err := ParseUint256(ref.Reference)
	if err != nil || id.IsZero() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func ValidateSelection(selection domainchain.Selection) error {
	if selection.Validate() != nil || selection.Profile != Descriptor().Ref || ValidateChain(selection.Chain) != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// CheckKeyCompatibility checks public facts from trusted DI/backend resolution.
// It does not establish key ownership, unlock, authorization or key validity.
func CheckKeyCompatibility(caps domainchain.KeyCapabilities, request domainchain.DerivationRequest) error {
	descriptor := Descriptor()
	if caps.Validate() != nil || request.Validate() != nil || caps.Signing != descriptor.Signing || caps.DerivationScheme != descriptor.DerivationScheme || request.Scheme != descriptor.DerivationScheme {
		return domaincore.ErrInvalidArgument
	}
	path, err := domainwallet.ParseDerivationPath(request.Path)
	if err != nil {
		return domaincore.ErrInvalidArgument
	}
	indices, err := path.Indices()
	if err != nil || len(indices) == 0 {
		return domaincore.ErrInvalidArgument
	}
	for _, index := range indices {
		if index&domainwallet.HardenedDerivationBit != 0 {
			if !caps.DerivesHardened {
				return domaincore.ErrInvalidArgument
			}
		} else if !caps.DerivesNonHardened {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

// FeeSelection is committed by the Intent codec. The empty mode identifies v1 records.
type FeeSelection string

const (
	FeesAutomatic FeeSelection = "automatic"
	FeesExact     FeeSelection = "exact"
)

type IntentScope struct {
	FeeSelection FeeSelection `json:",omitempty"`
	Units        AssetUnits   `json:",omitzero"`
	FeeContract  FeeContract  `json:",omitempty"`
	Selection    domainchain.Selection
	From         domainaddress.Ref
}

func (s IntentScope) Validate() error {
	if (s.FeeSelection != "" && s.FeeSelection != FeesAutomatic && s.FeeSelection != FeesExact) || s.FeeContract.Rule() == "" || ValidateSelection(s.Selection) != nil || s.From.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
