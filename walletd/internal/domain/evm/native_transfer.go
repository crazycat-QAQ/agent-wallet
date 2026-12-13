package evm

import (
	"fmt"
	"log/slog"

	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// NativeTransferBaseGas is the v1 empty-data, empty-access-list Type-2 floor.
// It is not an estimate or a promise that the recipient has no executable code.
const NativeTransferBaseGas = uint64(21000)

// NativeTransferPreparation is trusted internal input, not a transport DTO.
// Source must be resolved from the server's repository; Capabilities must come
// from its registered backend. Parameters are already chosen by the caller's
// nonce/network workflow. This model neither allocates nor authorizes them.
type NativeTransferPreparation struct {
	Intent       EVMNativeTransferIntent
	Source       address.Record
	Capabilities chain.KeyCapabilities
	Parameters   EIP1559Parameters
}

func (q NativeTransferPreparation) Validate() error {
	if q.Intent.Validate() != nil {
		return core.ErrInvalidArgument
	}
	f := q.Intent.Fields()
	return validatePreparation(f.Scope, q.Source, q.Capabilities, q.Parameters, f.Fees)
}

// DecodedNativeTransfer is the exact public meaning of a native Plan. It is
// detached, immutable and carries no approval, lease or wire representation.
// Header/Parameters retain every binding, version and chosen fee/nonce field.
type DecodedNativeTransfer struct {
	header     PlanHeader
	parameters EIP1559Parameters
	to         Address
	amount     Uint256
}

func NewDecodedNativeTransfer(h PlanHeader, p EIP1559Parameters, f NativeTransferPlanFields) (DecodedNativeTransfer, error) {
	d := DecodedNativeTransfer{header: h, parameters: p, to: f.To, amount: f.Amount}
	if err := d.Validate(); err != nil {
		return DecodedNativeTransfer{}, err
	}
	return d, nil
}
func (d DecodedNativeTransfer) Validate() error {
	if d.header.Validate() != nil || validateBaseParameters(d.parameters) != nil || d.to.Validate() != nil || validateNativeOutlay(d.amount, d.parameters.fees()) != nil {
		return core.ErrInvalidArgument
	}

	return nil
}
func (d DecodedNativeTransfer) Header() PlanHeader            { return d.header }
func (d DecodedNativeTransfer) Parameters() EIP1559Parameters { return d.parameters }
func (d DecodedNativeTransfer) To() Address                   { return d.to }
func (d DecodedNativeTransfer) Amount() Uint256               { return d.amount }
func (DecodedNativeTransfer) OperationKind() OperationKind    { return NativeTransfer }
func (DecodedNativeTransfer) AccountingMode() AccountingMode  { return TransferAccounting }
func (DecodedNativeTransfer) MarshalJSON() ([]byte, error) {
	return nil, core.ErrInvalidMessageEncoding
}
func (d *DecodedNativeTransfer) UnmarshalJSON([]byte) error {
	if d != nil {
		*d = DecodedNativeTransfer{}
	}
	return core.ErrInvalidMessageEncoding
}
func (DecodedNativeTransfer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("DecodedNativeTransfer{EVM_NATIVE_TRANSFER}"))
}
func (DecodedNativeTransfer) LogValue() slog.Value {
	return slog.StringValue("DecodedNativeTransfer{EVM_NATIVE_TRANSFER}")
}
