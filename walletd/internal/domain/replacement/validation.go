package replacement

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
)

func PrepareAction(kind Kind, principal identity.PrincipalType) (identity.APIAction, error) {
	if kind == CancelOwn && principal == identity.PrincipalAgent {
		return identity.ActionCancelOwn, nil
	}
	if kind == Speedup && principal == identity.PrincipalAgent {
		return identity.ActionTransactionSpeedup, nil
	}
	if kind == Fill || kind == Cancel {
		if principal == identity.PrincipalOwner {
			return identity.ActionOwnerNonceRepairPrepare, nil
		}
		if principal == identity.PrincipalAgent {
			return identity.ActionNonceRepairPrepare, nil
		}
	}
	return "", core.ErrAuthorizationDenied
}
func ConfirmAction(principal identity.PrincipalType) identity.APIAction {
	if principal == identity.PrincipalOwner {
		return identity.ActionOwnerNonceRepairConfirm
	}
	return identity.ActionTransactionConfirm
}
func AbortAction(principal identity.PrincipalType) identity.APIAction {
	if principal == identity.PrincipalOwner {
		return identity.ActionTransactionAbort
	}
	return identity.ActionTransactionCancel
}
func VerifyPlan(source, next evm.TransactionPlan, kind Kind) error {
	if source.ValidateStructure() != nil || next.ValidateStructure() != nil || source.Header().Binding != next.Header().Binding || source.Parameters().FeeContract != next.Parameters().FeeContract || source.Parameters().From != next.Parameters().From || source.Parameters().Nonce != next.Parameters().Nonce {
		return core.ErrScopeMismatch
	}
	a, b := source.Parameters(), next.Parameters()
	if a.Units.Native != b.Units.Native {
		return core.ErrScopeMismatch
	}
	if kind == Speedup {
		if a.Units != b.Units || source.OperationKind() != next.OperationKind() || source.AccountingMode() != next.AccountingMode() || source.To() != next.To() || source.Value() != next.Value() || !source.Data().Equal(next.Data()) || a.GasLimit != b.GasLimit || !FeeBumped(a.MaxFeePerGas, b.MaxFeePerGas) || !FeeBumped(a.MaxPriorityFeePerGas, b.MaxPriorityFeePerGas) {
			return core.ErrInvalidArgument
		}
	} else {
		if next.OperationKind() != evm.NativeTransfer || next.To() != b.From || !next.Value().IsZero() || next.Data().Len() != 0 {
			return core.ErrAuthorizationDenied
		}
		if (kind == Cancel || kind == CancelOwn) && (!FeeBumped(a.MaxFeePerGas, b.MaxFeePerGas) || !FeeBumped(a.MaxPriorityFeePerGas, b.MaxPriorityFeePerGas)) {
			return core.ErrInvalidArgument
		}
	}
	return nil
}
func (k Kind) EvaluateWalletPolicy(rule evm.PolicyRules, plan evm.TransactionPlan) (evm.PolicyRuleEvaluation, error) {
	if k == CancelOwn {
		return evm.EvaluateOwnCancellation(rule, plan, plan.Parameters().Quote, true)
	}
	if k != Speedup {
		return evm.PolicyRuleEvaluation{}, core.ErrAuthorizationDenied
	}
	return evm.EvaluatePolicyRules(rule, plan)
}
func CheckRepairBudget(g Grant, s quota.Snapshot, candidate quota.Entry, exclude bool) error {
	if g.Validate() != nil || s.Validate() != nil || candidate.Validate() != nil || candidate.GrantHash == nil {
		return core.ErrInvalidArgument
	}
	total := quota.Zero()
	count := uint64(0)
	for _, e := range s.Entries {
		if e.GrantHash == nil || *e.GrantHash != *candidate.GrantHash {
			continue
		}
		if exclude && e.Ref == candidate.Ref {
			continue
		}
		count++
		cost := quota.Zero()
		switch e.State {
		case quota.Reserved, quota.Exposed:
			cost = e.EVM.MaximumGasCost
		case quota.Settled:
			cost = e.Settlement.ActualGas
		}
		var err error
		total, err = quota.Add(total, cost)
		if err != nil {
			return err
		}
	}
	cost, err := g.Fees.MaxNativeFee()
	if err != nil || g.FeeContract != evm.AdditiveEstimateV1 && quota.Compare(candidate.EVM.MaximumGasCost, cost) > 0 {
		return core.ErrAuthorizationDenied
	}
	total, err = quota.Add(total, candidate.EVM.MaximumGasCost)
	if err != nil {
		return err
	}
	if quota.Compare(total, g.TotalGas) > 0 || count+1 > g.MaxVariants {
		return quota.Insufficient
	}
	return nil
}

type Error string

func (e Error) Error() string { return string(e) }

const InsufficientBalance Error = "REPAIR_INSUFFICIENT_BALANCE"
