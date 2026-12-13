package evm

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// NativeTransferCodec is stateless. It reuses the reviewed public-key mapping;
// public record/capability validity never becomes a private signing permission.
type NativeTransferCodec struct{}

var _ ports.NativeTransferCodec = NativeTransferCodec{}

func (NativeTransferCodec) Canonicalize(ctx context.Context, q model.NativeTransferPreparation) (model.TransactionPlan, error) {
	if err := validContext(ctx); err != nil {
		return model.TransactionPlan{}, err
	}
	if err := q.Validate(); err != nil {
		return model.TransactionPlan{}, err
	}
	h, err := resolvedPlanHeader(ctx, q.Source, q.Parameters)
	if err != nil {
		return model.TransactionPlan{}, err
	}
	f := q.Intent.Fields()
	p, err := model.NewNativeTransferPlan(h, q.Parameters, model.NativeTransferPlanFields{To: f.To, Amount: f.Amount})
	if err != nil {
		return model.TransactionPlan{}, err
	}
	if err = validContext(ctx); err != nil {
		return model.TransactionPlan{}, err
	}
	return p, nil
}

func (NativeTransferCodec) Decode(ctx context.Context, p model.TransactionPlan) (model.DecodedNativeTransfer, error) {
	if err := validContext(ctx); err != nil {
		return model.DecodedNativeTransfer{}, err
	}
	if p.ValidateStructure() != nil || p.OperationKind() != model.NativeTransfer || p.TransactionType() != model.EIP1559TransactionType || p.AccountingMode() != model.TransferAccounting || p.Data().Len() != 0 {
		return model.DecodedNativeTransfer{}, core.ErrInvalidArgument
	}
	f, err := p.NativeTransfer()
	if err != nil {
		return model.DecodedNativeTransfer{}, err
	}
	d, err := model.NewDecodedNativeTransfer(p.Header(), p.Parameters(), f)
	if err != nil {
		return model.DecodedNativeTransfer{}, err
	}
	if err = validContext(ctx); err != nil {
		return model.DecodedNativeTransfer{}, err
	}
	return d, nil
}

func (c NativeTransferCodec) Verify(ctx context.Context, q model.NativeTransferPreparation, p model.TransactionPlan) error {
	expected, err := c.Canonicalize(ctx, q)
	if err != nil {
		return err
	}
	actual, err := c.Decode(ctx, p)
	if err != nil {
		return err
	}
	if actual.Header() != expected.Header() {
		return core.ErrScopeMismatch
	}
	if actual.Parameters() != expected.Parameters() || actual.To() != expected.To() || actual.Amount() != expected.Value() {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}
