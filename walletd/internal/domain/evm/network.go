package evm

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// FeeRule identifies reviewed network mechanics, independent of the Owner grant.
type FeeRule string

const (
	ReadOnlyNetwork FeeRule = "read-only/v1"
	ExecutionFees   FeeRule = "execution/v1"
	InclusiveFees   FeeRule = "inclusive-rollup/v1"
	AdditiveFees    FeeRule = "additive-rollup/v1"
)

type Network struct {
	Name, Symbol string
	Decimals     uint8
	Rule         FeeRule
}

func NetworkPreset(id string) (Network, bool) {
	switch id {
	case "1":
		return Network{"Ethereum", "ETH", 18, ExecutionFees}, true
	case "56":
		return Network{"BSC", "BNB", 18, ExecutionFees}, true
	case "8453":
		return Network{"Base", "ETH", 18, AdditiveFees}, true
	case "42161":
		return Network{"Arbitrum-One", "ETH", 18, InclusiveFees}, true
	default:
		return Network{}, false
	}
}

func (n Network) Validate(id string) error {
	if len(n.Name) == 0 || len(n.Name) > 64 || !utf8.ValidString(n.Name) || strings.TrimSpace(n.Name) != n.Name || strings.IndexFunc(n.Name, unicode.IsControl) >= 0 || !core.ValidToken(n.Symbol, 16) {
		return core.ErrInvalidArgument
	}
	switch n.Rule {
	case ReadOnlyNetwork, ExecutionFees, InclusiveFees, AdditiveFees:
	default:
		return core.ErrInvalidArgument
	}
	if known, ok := NetworkPreset(id); ok && ((n.Rule != ReadOnlyNetwork && n.Rule != known.Rule) || n.Decimals != known.Decimals || n.Symbol != known.Symbol) {
		return core.ErrScopeMismatch
	}
	return nil
}

type Networks map[chain.Ref]Network

func RegisteredNetworks(profiles []RPCSettings) Networks {
	nets := make(Networks, len(profiles))
	for _, p := range profiles {
		nets[p.Selection.Chain] = p.Network
	}
	return nets
}

// New grants and final gates share this check. Historical records are decoded
// without consulting the current deployment configuration.
func (nets Networks) Check(selection chain.Selection, usage PolicyUsage) error {
	n, ok := nets[selection.Chain]
	_, preset := NetworkPreset(selection.Chain.Reference)
	// Legacy instances could sign their known networks without an RPC. A new
	// custom chain must have an operator-selected endpoint on its authority.
	if !ok && (len(nets) > 0 || (nets != nil && !preset)) {
		return core.ErrScopeMismatch
	}
	if n != (Network{}) && n.Decimals != usage.NativeMetadata.Decimals {
		return core.ErrScopeMismatch
	}
	return n.CheckNewContract(selection, usage.FeeContract)
}

func (n Network) CheckNewContract(selection chain.Selection, contract FeeContract) error {
	rule := NetworkFeeRule(selection.Chain.Reference, n)
	if (contract != "" && n == (Network{})) || contract.Rule() != rule {
		return core.ErrScopeMismatch
	}
	if rule != ExecutionFees && contract != InclusiveCapV1 && contract != AdditiveEstimateV1 {
		return core.ErrAuthorizationUnavailable
	}
	return nil
}

func NetworkFeeRule(id string, n Network) FeeRule {
	if n != (Network{}) {
		return n.Rule
	}
	if preset, ok := NetworkPreset(id); ok {
		return preset.Rule
	}
	return ExecutionFees // legacy, operator-selected v1 profile
}
