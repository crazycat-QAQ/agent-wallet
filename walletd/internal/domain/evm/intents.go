package evm

import (
	"fmt"
	"log/slog"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type OperationKind string

const (
	NativeTransfer      OperationKind = "EVM_NATIVE_TRANSFER"
	ERC20Transfer       OperationKind = "EVM_ERC20_TRANSFER"
	TrustedContractCall OperationKind = "EVM_TRUSTED_CONTRACT_CALL"
)

// Fields are constructor inputs, not API bodies or signed-message codecs.
// No nonce, caller-selected key/path, raw transaction or digest is accepted.
type NativeTransferFields struct {
	Scope  IntentScope
	To     Address
	Amount Uint256
	Fees   EIP1559FeeBounds
}

func validateIntentCost(scope IntentScope, value Uint256, fees EIP1559FeeBounds) error {
	if scope.FeeSelection == FeesAutomatic {
		if fees != (EIP1559FeeBounds{}) {
			return domaincore.ErrInvalidArgument
		}
		return value.Validate()
	}
	return validateNativeOutlay(value, fees)
}

type EVMNativeTransferIntent struct{ fields NativeTransferFields }

func NewEVMNativeTransferIntent(fields NativeTransferFields) (EVMNativeTransferIntent, error) {
	intent := EVMNativeTransferIntent{fields: fields}
	if err := intent.Validate(); err != nil {
		return EVMNativeTransferIntent{}, err
	}
	return intent, nil
}

func (i EVMNativeTransferIntent) OperationKind() OperationKind { return NativeTransfer }
func (i EVMNativeTransferIntent) Fields() NativeTransferFields { return i.fields }
func (i EVMNativeTransferIntent) Validate() error {
	f := i.fields
	if !f.Scope.Units.validFor(f.Scope.FeeContract, i.OperationKind()) || f.Scope.Validate() != nil || f.To.Validate() != nil || validateIntentCost(f.Scope, f.Amount, f.Fees) != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type ERC20TransferFields struct {
	Scope         IntentScope
	TokenContract Address
	To            Address
	Amount        Uint256
	Fees          EIP1559FeeBounds
}

type ERC20TransferIntent struct{ fields ERC20TransferFields }

func NewERC20TransferIntent(fields ERC20TransferFields) (ERC20TransferIntent, error) {
	intent := ERC20TransferIntent{fields: fields}
	if err := intent.Validate(); err != nil {
		return ERC20TransferIntent{}, err
	}
	return intent, nil
}

func (i ERC20TransferIntent) OperationKind() OperationKind { return ERC20Transfer }
func (i ERC20TransferIntent) Fields() ERC20TransferFields  { return i.fields }
func (i ERC20TransferIntent) Validate() error {
	f := i.fields
	// Token Amount and native gas have different units: never add them.
	if !f.Scope.Units.validFor(f.Scope.FeeContract, i.OperationKind()) || f.Scope.Validate() != nil || f.TokenContract.Validate() != nil || f.To.Validate() != nil || f.Amount.Validate() != nil || validateIntentCost(f.Scope, Uint256FromBytes([32]byte{}), f.Fees) != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type TrustedContractCallFields struct {
	Scope           IntentScope
	ContractAddress Address
	NativeValue     Uint256
	Calldata        Calldata
	Fees            EIP1559FeeBounds
}

type EVMTrustedContractCallIntent struct{ fields TrustedContractCallFields }

func NewEVMTrustedContractCallIntent(fields TrustedContractCallFields) (EVMTrustedContractCallIntent, error) {
	intent := EVMTrustedContractCallIntent{fields: fields}
	if err := intent.Validate(); err != nil {
		return EVMTrustedContractCallIntent{}, err
	}
	return intent, nil
}

func (i EVMTrustedContractCallIntent) OperationKind() OperationKind      { return TrustedContractCall }
func (i EVMTrustedContractCallIntent) Fields() TrustedContractCallFields { return i.fields }
func (i EVMTrustedContractCallIntent) Validate() error {
	f := i.fields
	if !f.Scope.Units.validFor(f.Scope.FeeContract, i.OperationKind()) || f.Scope.Validate() != nil || f.ContractAddress.Validate() != nil || f.Calldata.Validate() != nil || validateIntentCost(f.Scope, f.NativeValue, f.Fees) != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// No default empty-object encoding or stale object reuse. A later explicit
// versioned codec must encode every field and reject unknown/duplicate fields.
func (EVMNativeTransferIntent) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrInvalidMessageEncoding
}
func (ERC20TransferIntent) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrInvalidMessageEncoding
}
func (EVMTrustedContractCallIntent) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrInvalidMessageEncoding
}
func (i *EVMNativeTransferIntent) UnmarshalJSON([]byte) error {
	if i != nil {
		*i = EVMNativeTransferIntent{}
	}
	return domaincore.ErrInvalidMessageEncoding
}
func (i *ERC20TransferIntent) UnmarshalJSON([]byte) error {
	if i != nil {
		*i = ERC20TransferIntent{}
	}
	return domaincore.ErrInvalidMessageEncoding
}
func (i *EVMTrustedContractCallIntent) UnmarshalJSON([]byte) error {
	if i != nil {
		*i = EVMTrustedContractCallIntent{}
	}
	return domaincore.ErrInvalidMessageEncoding
}

func (i EVMNativeTransferIntent) Format(s fmt.State, _ rune) { _, _ = fmt.Fprint(s, i.OperationKind()) }
func (i ERC20TransferIntent) Format(s fmt.State, _ rune)     { _, _ = fmt.Fprint(s, i.OperationKind()) }
func (i EVMTrustedContractCallIntent) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, i.OperationKind())
}
func (i EVMNativeTransferIntent) LogValue() slog.Value {
	return slog.StringValue(string(i.OperationKind()))
}
func (i ERC20TransferIntent) LogValue() slog.Value {
	return slog.StringValue(string(i.OperationKind()))
}
func (i EVMTrustedContractCallIntent) LogValue() slog.Value {
	return slog.StringValue(string(i.OperationKind()))
}
