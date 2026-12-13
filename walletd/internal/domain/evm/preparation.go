package evm

import (
	"bytes"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Shared public checks only. Callers validate their explicit Intent branch;
// Source/Capabilities are resolved by trusted server workflows, not this helper.
func validatePreparation(scope IntentScope, source address.Record, caps chain.KeyCapabilities, p EIP1559Parameters, bounds EIP1559FeeBounds) error {
	if source.Validate() != nil || p.Validate() != nil || ValidateSelection(source.Scope.Selection) != nil {
		return core.ErrInvalidArgument
	}
	s := source.Scope
	if scope.Units != p.Units || scope.FeeContract != p.FeeContract || scope.From != source.Ref || scope.Selection != s.Selection || caps.BackendID != s.BackendID {
		return core.ErrScopeMismatch
	}
	if e := CheckKeyCompatibility(caps, chain.DerivationRequest{Scheme: s.Scheme, Path: source.Path.String()}); e != nil {
		return e
	}
	sender, e := ParseCanonicalAddress(source.NormalizedAddress)
	if e != nil {
		return e
	}
	if sender != p.From {
		return core.ErrScopeMismatch
	}
	if scope.FeeSelection == FeesAutomatic {
		return validateBaseParameters(p)
	}
	if scope.FeeSelection == FeesExact && p.fees() != bounds {
		return core.ErrScopeMismatch
	}
	return validateChosenParameters(p, bounds)
}
func validateBaseParameters(p EIP1559Parameters) error {
	if p.Validate() != nil {
		return core.ErrInvalidArgument
	}
	gas, _ := p.GasLimit.Uint64()
	// This common base floor is not a calldata/fork-aware intrinsic-gas check or
	// an execution estimate. Those need trusted network rules/RPC later.
	if gas < NativeTransferBaseGas {
		return core.ErrInvalidArgument
	}
	return nil
}
func validateChosenParameters(p EIP1559Parameters, bounds EIP1559FeeBounds) error {
	if validateBaseParameters(p) != nil || bounds.Validate() != nil {
		return core.ErrInvalidArgument
	}
	gas, _ := p.GasLimit.Uint64()
	ceiling, _ := bounds.MaxGasLimit.Uint64()
	if gas > ceiling || bytes.Compare(p.MaxFeePerGas.value[:], bounds.MaxFeePerGas.value[:]) > 0 || bytes.Compare(p.MaxPriorityFeePerGas.value[:], bounds.MaxPriorityFeePerGas.value[:]) > 0 {
		return core.ErrInvalidArgument
	}
	return nil
}
