package evm

import (
	"context"

	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// IntentValidator has no signing, private-material, RPC or broadcast methods.
// Validation is structural; Owner/Agent authorization and Plan binding follow.
type IntentValidator interface {
	ParseAddress(context.Context, string) (domainevm.Address, error)
	ValidateNative(context.Context, domainevm.EVMNativeTransferIntent) error
	ValidateERC20(context.Context, domainevm.ERC20TransferIntent) error
	ValidateTrustedContractCall(context.Context, domainevm.EVMTrustedContractCallIntent) error
}
