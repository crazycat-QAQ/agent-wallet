package protocol

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Discovery is the public projection of the currently readable policy.
type DiscoveryWallet struct {
	Validity   *PolicyValidity       `json:"policy_validity,omitempty"`
	Addresses  *[]PublicAddress      `json:"addresses,omitempty"`
	Leases     *core.WalletLeaseView `json:"leases,omitempty"`
	ID         string                `json:"wallet_id"`
	Mode       string                `json:"mode"`
	Agent      string                `json:"agent_id"`
	Credential string                `json:"credential_version"`
	Binding    string                `json:"binding_version"`
	Policy     string                `json:"policy_version"`
	Actions    []string              `json:"actions"`
	Chains     []DiscoveryChain      `json:"chains"`
}
type DiscoveryChain struct {
	Spending  *SpendingRules   `json:"spending_rules,omitempty"`
	Namespace string           `json:"namespace"`
	ID        string           `json:"chain_id"`
	Profile   string           `json:"profile_id"`
	Rules     int              `json:"rules_version"`
	Fee       string           `json:"fee_contract"`
	Native    DiscoveryUnit    `json:"native_unit"`
	Tokens    []DiscoveryToken `json:"tokens"`
}
type DiscoveryUnit struct {
	Decimals uint8  `json:"decimals"`
	Version  string `json:"version"`
}
type DiscoveryToken struct {
	Amount   *PublicLimit  `json:"amount,omitempty"`
	Contract string        `json:"contract"`
	Unit     DiscoveryUnit `json:"unit"`
}

type AddressQuery struct {
	Wallet  string `json:"wallet_id"`
	Chain   string `json:"chain_id"`
	ID      string `json:"address_id,omitempty"`
	Address string `json:"address,omitempty"`
	After   string `json:"after,omitempty"`
}
type PublicAddress struct {
	ID      string `json:"address_id"`
	Address string `json:"address"`
	Chain   string `json:"chain_id"`
}

type PolicyValidity struct {
	From  int64 `json:"not_before_ms"`
	Until int64 `json:"expires_at_ms"`
}
type PublicLimit struct {
	Single evm.Uint256 `json:"per_transaction"`
	Window evm.Uint256 `json:"per_window"`
}
type PublicTrust struct {
	Contract   evm.Address        `json:"contract"`
	Methods    string             `json:"methods"`
	Accounting evm.AccountingMode `json:"accounting"`
}
type SpendingRules struct {
	AllowNative bool              `json:"allow_native_transfer"`
	Recipients  []evm.Address     `json:"recipients"`
	Denied      []evm.Address     `json:"denied"`
	Trusted     []PublicTrust     `json:"trusted"`
	Native      PublicLimit       `json:"native_amount"`
	Fees        evm.FeePolicyView `json:"fee_policy"`
}
