package evm

import (
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// TransactionIntent is a closed wrapper around the three existing immutable
// intents. It adds no raw hash, arbitrary operation, nonce or caller key/path.
type TransactionIntent struct {
	kind   OperationKind
	native EVMNativeTransferIntent
	token  ERC20TransferIntent
	call   EVMTrustedContractCallIntent
}

func NativeIntent(i EVMNativeTransferIntent) (TransactionIntent, error) {
	v := TransactionIntent{kind: NativeTransfer, native: i}
	if e := v.Validate(); e != nil {
		return TransactionIntent{}, e
	}
	return v, nil
}
func TokenIntent(i ERC20TransferIntent) (TransactionIntent, error) {
	v := TransactionIntent{kind: ERC20Transfer, token: i}
	if e := v.Validate(); e != nil {
		return TransactionIntent{}, e
	}
	return v, nil
}
func ContractIntent(i EVMTrustedContractCallIntent) (TransactionIntent, error) {
	v := TransactionIntent{kind: TrustedContractCall, call: i}
	if e := v.Validate(); e != nil {
		return TransactionIntent{}, e
	}
	return v, nil
}
func (i TransactionIntent) Validate() error {
	switch i.kind {
	case NativeTransfer:
		return i.native.Validate()
	case ERC20Transfer:
		return i.token.Validate()
	case TrustedContractCall:
		return i.call.Validate()
	}
	return core.ErrInvalidArgument
}
func (i TransactionIntent) OperationKind() OperationKind { return i.kind }
func (i TransactionIntent) Scope() IntentScope {
	switch i.kind {
	case NativeTransfer:
		return i.native.Fields().Scope
	case ERC20Transfer:
		return i.token.Fields().Scope
	case TrustedContractCall:
		return i.call.Fields().Scope
	}
	return IntentScope{}
}
func (i TransactionIntent) Fees() EIP1559FeeBounds {
	switch i.kind {
	case NativeTransfer:
		return i.native.Fields().Fees
	case ERC20Transfer:
		return i.token.Fields().Fees
	case TrustedContractCall:
		return i.call.Fields().Fees
	}
	return EIP1559FeeBounds{}
}
func (i TransactionIntent) Native() (EVMNativeTransferIntent, error) {
	if i.kind != NativeTransfer || i.Validate() != nil {
		return EVMNativeTransferIntent{}, core.ErrInvalidArgument
	}
	return i.native, nil
}
func (i TransactionIntent) Token() (ERC20TransferIntent, error) {
	if i.kind != ERC20Transfer || i.Validate() != nil {
		return ERC20TransferIntent{}, core.ErrInvalidArgument
	}
	return i.token, nil
}
func (i TransactionIntent) Contract() (EVMTrustedContractCallIntent, error) {
	if i.kind != TrustedContractCall || i.Validate() != nil {
		return EVMTrustedContractCallIntent{}, core.ErrInvalidArgument
	}
	return i.call, nil
}
func (TransactionIntent) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (i *TransactionIntent) UnmarshalJSON([]byte) error {
	if i != nil {
		*i = TransactionIntent{}
	}
	return core.ErrInvalidMessageEncoding
}
func (i TransactionIntent) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "TransactionIntent{", i.kind, "}")
}
func (i TransactionIntent) LogValue() slog.Value { return slog.StringValue(string(i.kind)) }
