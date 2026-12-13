package quota

import (
	"context"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// ReadView computes all remaining amounts at one time in the authority's current transaction.
func ReadView(ctx context.Context, tx storage.TxPorts, scope model.Scope, f policy.ManifestFields, now time.Time) (evm.QuotaView, error) {
	snap, e := verifiedSnapshot(ctx, tx, scope)
	if e != nil {
		return evm.QuotaView{}, e
	}
	view := evm.QuotaView{AsOf: now, PolicyVersion: f.PolicyVersion, LedgerVersion: snap.Head.Version, Chains: []evm.ChainQuota{}}
	for _, rule := range f.Rules.EVM {
		remaining, e := model.Available(f.Rules, snap, rule.Selection, nil, now)
		if e != nil {
			return evm.QuotaView{}, e
		}
		row := evm.ChainQuota{ChainID: rule.Selection.Chain.Reference, Native: remaining.Native, Gas: remaining.Gas, Transactions: remaining.Transactions, Outstanding: remaining.Outstanding, OutstandingLimit: rule.MaxOutstanding, Rate: remaining.Rate, Tokens: map[string]evm.Uint256{}}
		row.FeePolicy = evm.FeePolicyView{
			MaxGasLimit:          rule.Fees.MaxGasLimit,
			MaxFee:               rule.Fees.MaxFeePerGas,
			MaxTip:               rule.Fees.MaxPriorityFeePerGas,
			BudgetPerTransaction: rule.GasBudget.PerTransaction,
			BudgetPerWindow:      rule.GasBudget.PerWindow,
			Window:               string(f.Rules.Window),
			FeeContract:          rule.FeeContract,
		}
		for _, t := range rule.Tokens {
			v, e := model.Available(f.Rules, snap, rule.Selection, &evm.PolicyTokenUsage{Contract: t.Contract, Metadata: t.Metadata}, now)
			if e != nil {
				return evm.QuotaView{}, e
			}
			addr, _ := t.Contract.Hex()
			row.Tokens[addr] = v.Token
		}
		view.Chains = append(view.Chains, row)
	}
	return view, nil
}
