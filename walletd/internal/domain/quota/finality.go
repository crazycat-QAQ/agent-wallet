package quota

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func SameTransaction(p evm.TransactionPlan, t evm.ObservedTransaction) bool {
	n, _ := p.Parameters().Nonce.Uint64()
	gas, _ := p.Parameters().GasLimit.Uint64()
	return p.Header().Binding.Selection == t.Selection && p.Parameters().From == t.Sender && n == t.Nonce && p.To() == t.To && p.Value() == t.Value && p.Data().Equal(t.Data) && gas == t.GasLimit && p.Parameters().MaxFeePerGas == t.MaxFeePerGas && p.Parameters().MaxPriorityFeePerGas == t.MaxPriorityFeePerGas
}
func FinalEvidence(q evm.EvidenceQuery, e evm.ChainEvidence) (out EVMFinalized, err error) {
	if q.Plan.Parameters().FeeContract == evm.AdditiveCapV1 || !e.Query.Plan.Equal(q.Plan) || e.Query.ObservationStart != q.ObservationStart || e.Query.ExpectedHash != q.ExpectedHash || e.State != evm.EvidenceFinalizedSuccess && e.State != evm.EvidenceFinalizedRevert || e.Reason != "" {
		return out, core.ErrAuthorizationUnavailable
	}
	t, r := e.Transaction, e.Receipt
	n, _ := q.Plan.Parameters().Nonce.Uint64()
	if t.Selection != q.Plan.Header().Binding.Selection || t.Sender != q.Plan.Parameters().From || t.Nonce != n || t.Pending || t.Hash.Validate() != nil || r.Hash != t.Hash || r.Block.Number < q.ObservationStart || r.Block.Hash == [32]byte{} || e.FinalityAnchor.Hash == [32]byte{} || e.FinalityAnchor.Number < r.Block.Number || e.ObservedHead.Hash == [32]byte{} || e.ObservedHead.Number < e.FinalityAnchor.Number || r.GasUsed == 0 || r.GasUsed > t.GasLimit || r.EffectiveGasPrice.Validate() != nil || t.MaxFeePerGas.Validate() != nil || Compare(r.EffectiveGasPrice, t.MaxFeePerGas) > 0 || r.Succeeded != (e.State == evm.EvidenceFinalizedSuccess) {
		return out, core.ErrAuthorizationUnavailable
	}
	gas, _ := evm.NewGasLimit(r.GasUsed)
	cost, e2 := (evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: r.EffectiveGasPrice, MaxPriorityFeePerGas: Zero()}).MaxNativeFee()
	if e2 != nil {
		return out, e2
	}
	var parts evm.PaidFees
	preset, _ := evm.NetworkPreset(t.Selection.Chain.Reference)
	legacyAdditive := q.Plan.Parameters().FeeContract == "" && preset.Rule == evm.AdditiveFees
	if legacyAdditive || q.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1 {
		parts = evm.PaidFees{Execution: cost, L1Data: r.L1DataFee, Operator: r.OperatorFee}
		cost, e2 = parts.Total()
	}
	if e2 != nil || cost != e.GasCost {
		return out, core.ErrAuthorizationUnavailable
	}
	if legacyAdditive && SameTransaction(q.Plan, t) {
		p := q.Plan.Parameters()
		limit, err := (evm.EIP1559FeeBounds{MaxGasLimit: p.GasLimit, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas}).MaxNativeFee()
		if err != nil || Compare(cost, limit) > 0 {
			return out, core.ErrAuthorizationUnavailable
		}
	}
	value := Zero()
	if r.Succeeded {
		value = t.Value
	}
	if value.Validate() != nil || value != e.OuterValueSpent {
		return out, core.ErrAuthorizationUnavailable
	}
	hash, _ := t.Hash.Bytes32()
	return EVMFinalized{Fees: parts, FeeContract: q.Plan.Parameters().FeeContract, TransactionHash: hash, ReceiptBlock: r.Block, FinalityAnchor: e.FinalityAnchor, Success: r.Succeeded, ActualGas: cost, OuterValueSpent: value, TokenTransferProven: e.TokenTransferProven}, nil
}
