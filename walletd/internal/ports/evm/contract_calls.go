package evm

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Fixed transfer(address,uint256) only. No arbitrary ABI/method/type input or
// SDK object. These public semantics do not establish authorization/execution.
type ERC20TransferCodec interface {
	EncodeTransfer(context.Context, model.ERC20TransferArguments) (model.Calldata, error)
	DecodeTransfer(context.Context, model.Calldata) (model.ERC20TransferArguments, error)
	Canonicalize(context.Context, model.ERC20TransferPreparation) (model.TransactionPlan, error)
	Decode(context.Context, model.TransactionPlan) (model.DecodedERC20Transfer, error)
	Verify(context.Context, model.ERC20TransferPreparation, model.TransactionPlan) error
}

// The Owner's address whitelist is checked by a separate policy workflow.
// Preserve arbitrary bounded data, including empty/short input and any method.
// Decode exposes only the outer operation, never inferred internal token spend.
type TrustedContractCallCodec interface {
	Canonicalize(context.Context, model.TrustedContractCallPreparation) (model.TransactionPlan, error)
	Decode(context.Context, model.TransactionPlan) (model.DecodedTrustedContractCall, error)
	Verify(context.Context, model.TrustedContractCallPreparation, model.TransactionPlan) error
}
