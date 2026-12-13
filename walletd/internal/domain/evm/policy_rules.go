package evm

import (
	"bytes"
	"slices"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const MaxPolicyAddresses = 128
const MaxPolicyTokens = 64
const MaxPolicyTrustedCalls = 64
const AllContractMethods = "all_methods"

// AmountLimit uses asset base units. Explicit zero denies spending; a missing
// Uint256 is invalid. The same window is selected by the enclosing policy.
type AmountLimit struct {
	PerTransaction Uint256
	PerWindow      Uint256
}

func (v AmountLimit) Validate() error {
	if v.PerTransaction.Validate() != nil || v.PerWindow.Validate() != nil || bytes.Compare(v.PerTransaction.value[:], v.PerWindow.value[:]) > 0 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type PolicyAssetMetadata struct {
	Decimals uint8
	Version  domaincore.StateVersion
}

func (m PolicyAssetMetadata) Validate() error {
	if m.Version == 0 || uint64(m.Version) > domaincore.MaxVersion {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type TokenPolicy struct {
	Contract Address
	Metadata PolicyAssetMetadata
	Amount   AmountLimit
}

// This is an explicit grant for ALL methods at this chain's exact target.
// Ordinary token/recipient entries never imply this grant.
type TrustedContractPolicy struct {
	Contract   Address
	Methods    string
	Accounting AccountingMode
}

// PolicyRules is the EVM-specific branch of a versioned policy. Gas, account
// nonce capacity, EVM addresses and uint256 never become generic chain fields.
// These are signed ceilings, not a decision or a dynamic quota ledger.
type PolicyRules struct {
	FeeContract         FeeContract `json:",omitempty"`
	Selection           domainchain.Selection
	AllowNativeTransfer bool
	Recipients          []Address
	DeniedRecipients    []Address
	Tokens              []TokenPolicy
	TrustedCalls        []TrustedContractPolicy
	NativeMetadata      PolicyAssetMetadata
	NativeValue         AmountLimit // Shared by ALL operations; Native Transfer counts once.
	Fees                EIP1559FeeBounds
	GasBudget           AmountLimit // Native base units, separate from Value.
	MaxOutstanding      uint64
	MaxVariantsPerNonce uint64 // Includes the original variant; replacement uses the same slot.
}

func (r PolicyRules) Clone() PolicyRules {
	r.Recipients = slices.Clone(r.Recipients)
	r.DeniedRecipients = slices.Clone(r.DeniedRecipients)
	r.Tokens = slices.Clone(r.Tokens)
	r.TrustedCalls = slices.Clone(r.TrustedCalls)
	return r
}

func (r PolicyRules) Validate() error {
	if r.FeeContract.Rule() == "" || ValidateSelection(r.Selection) != nil || r.NativeMetadata.Validate() != nil || r.NativeValue.Validate() != nil ||
		r.GasBudget.Validate() != nil || validateNativeOutlay(r.NativeValue.PerTransaction, r.Fees) != nil ||
		r.MaxOutstanding == 0 || r.MaxOutstanding > domaincore.MaxVersion || r.MaxVariantsPerNonce == 0 || r.MaxVariantsPerNonce > domaincore.MaxVersion ||
		!policyAddresses(r.Recipients) || !policyAddresses(r.DeniedRecipients) || len(r.Tokens) > MaxPolicyTokens || len(r.TrustedCalls) > MaxPolicyTrustedCalls {
		return domaincore.ErrInvalidArgument
	}
	for i, token := range r.Tokens {
		if token.Contract.Validate() != nil || token.Metadata.Validate() != nil || token.Amount.Validate() != nil ||
			i > 0 && bytes.Compare(r.Tokens[i-1].Contract.value[:], token.Contract.value[:]) >= 0 {
			return domaincore.ErrInvalidArgument
		}
	}
	for i, call := range r.TrustedCalls {
		if call.Contract.Validate() != nil || call.Methods != AllContractMethods || call.Accounting != OuterTransactionOnly ||
			i > 0 && bytes.Compare(r.TrustedCalls[i-1].Contract.value[:], call.Contract.value[:]) >= 0 {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

func policyAddresses(list []Address) bool {
	if len(list) > MaxPolicyAddresses {
		return false
	}
	for i, address := range list {
		if address.Validate() != nil || i > 0 && bytes.Compare(list[i-1].value[:], address.value[:]) >= 0 {
			return false
		}
	}
	return true
}
