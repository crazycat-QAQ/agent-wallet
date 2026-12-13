package address

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const DeriveDomain = "agent-wallet/address-derive-body/v1"

type DeriveBody struct {
	Environment string
	Wallet      core.WalletRef
	Selection   chain.Selection
	OperationID core.OperationID
}

func (b DeriveBody) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || b.Wallet.Validate() != nil || b.Selection.Validate() != nil || !b.OperationID.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type DeriveResult struct {
	OperationID  core.OperationID `json:"operation_id"`
	WalletID     core.WalletID    `json:"wallet_id"`
	AddressID    string           `json:"address_id"`
	ChainID      string           `json:"chain_id"`
	ProfileID    string           `json:"profile_id"`
	RulesVersion uint32           `json:"rules_version"`
	Index        uint32           `json:"index"`
	Path         string           `json:"path"`
	Address      string           `json:"address"`
}

func (r Record) PublicResult() DeriveResult {
	return DeriveResult{r.OperationID, r.Ref.Wallet.WalletID, r.Ref.AddressID, r.Scope.Selection.Chain.Reference, r.Scope.Selection.Profile.ID, r.Scope.Selection.Profile.RulesVersion, r.Index, r.Path.String(), r.NormalizedAddress}
}
