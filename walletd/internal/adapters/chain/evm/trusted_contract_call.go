package evm

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// Public outer transaction semantics only, not an Owner whitelist decision.
// Never interpret/restrict selectors or infer token movements/allowances.
type TrustedContractCallCodec struct{}

var _ ports.TrustedContractCallCodec = TrustedContractCallCodec{}

func (TrustedContractCallCodec) Canonicalize(ctx context.Context, q model.TrustedContractCallPreparation) (model.TransactionPlan, error) {
	if e := validContext(ctx); e != nil {
		return model.TransactionPlan{}, e
	}
	if e := q.Validate(); e != nil {
		return model.TransactionPlan{}, e
	}
	h, e := resolvedPlanHeader(ctx, q.Source, q.Parameters)
	if e != nil {
		return model.TransactionPlan{}, e
	}
	f := q.Intent.Fields()
	p, e := model.NewTrustedContractCallPlan(h, q.Parameters, model.TrustedContractCallPlanFields{ContractAddress: f.ContractAddress, NativeValue: f.NativeValue, Data: f.Calldata})
	if e != nil {
		return model.TransactionPlan{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.TransactionPlan{}, e
	}
	return p, nil
}
func (TrustedContractCallCodec) Decode(ctx context.Context, p model.TransactionPlan) (model.DecodedTrustedContractCall, error) {
	if e := validContext(ctx); e != nil {
		return model.DecodedTrustedContractCall{}, e
	}
	if p.ValidateStructure() != nil || p.OperationKind() != model.TrustedContractCall || p.TransactionType() != model.EIP1559TransactionType || p.AccountingMode() != model.OuterTransactionOnly {
		return model.DecodedTrustedContractCall{}, core.ErrInvalidArgument
	}
	f, e := p.TrustedContractCall()
	if e != nil {
		return model.DecodedTrustedContractCall{}, e
	}
	d, e := model.NewDecodedTrustedContractCall(p.Header(), p.Parameters(), f)
	if e != nil {
		return model.DecodedTrustedContractCall{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.DecodedTrustedContractCall{}, e
	}
	return d, nil
}
func (c TrustedContractCallCodec) Verify(ctx context.Context, q model.TrustedContractCallPreparation, p model.TransactionPlan) error {
	expected, e := c.Canonicalize(ctx, q)
	if e != nil {
		return e
	}
	actual, e := c.Decode(ctx, p)
	if e != nil {
		return e
	}
	if actual.Header() != expected.Header() {
		return core.ErrScopeMismatch
	}
	f, _ := expected.TrustedContractCall()
	if actual.Parameters() != expected.Parameters() || actual.ContractAddress() != f.ContractAddress || actual.NativeValue() != f.NativeValue || !actual.Data().Equal(f.Data) {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}
