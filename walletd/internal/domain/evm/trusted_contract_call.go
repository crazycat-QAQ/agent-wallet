package evm

import (
	"fmt"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// Trusted internal snapshots. The type's name does not establish an Owner
// whitelist decision. Authorization is a separate current policy check later.
type TrustedContractCallPreparation struct {
	Intent       EVMTrustedContractCallIntent
	Source       address.Record
	Capabilities chain.KeyCapabilities
	Parameters   EIP1559Parameters
}

func (q TrustedContractCallPreparation) Validate() error {
	if q.Intent.Validate() != nil {
		return core.ErrInvalidArgument
	}
	f := q.Intent.Fields()
	return validatePreparation(f.Scope, q.Source, q.Capabilities, q.Parameters, f.Fees)
}

// Only outer transaction facts. No invented token amount/recipient, allowance,
// swap result or approval decision; all permitted raw data bytes are retained.
type DecodedTrustedContractCall struct {
	header      PlanHeader
	parameters  EIP1559Parameters
	contract    Address
	nativeValue Uint256
	data        Calldata
}

func NewDecodedTrustedContractCall(h PlanHeader, p EIP1559Parameters, f TrustedContractCallPlanFields) (DecodedTrustedContractCall, error) {
	d := DecodedTrustedContractCall{header: h, parameters: p, contract: f.ContractAddress, nativeValue: f.NativeValue, data: f.Data}
	if e := d.Validate(); e != nil {
		return DecodedTrustedContractCall{}, e
	}
	return d, nil
}
func (d DecodedTrustedContractCall) Validate() error {
	if d.header.Validate() != nil || validateBaseParameters(d.parameters) != nil || d.contract.Validate() != nil || d.data.Validate() != nil || validateNativeOutlay(d.nativeValue, d.parameters.fees()) != nil {
		return core.ErrInvalidArgument
	}
	return nil
}
func (d DecodedTrustedContractCall) Header() PlanHeader            { return d.header }
func (d DecodedTrustedContractCall) Parameters() EIP1559Parameters { return d.parameters }
func (d DecodedTrustedContractCall) ContractAddress() Address      { return d.contract }
func (d DecodedTrustedContractCall) NativeValue() Uint256          { return d.nativeValue }
func (d DecodedTrustedContractCall) Data() Calldata                { return d.data }
func (DecodedTrustedContractCall) OperationKind() OperationKind    { return TrustedContractCall }
func (DecodedTrustedContractCall) AccountingMode() AccountingMode  { return OuterTransactionOnly }
func (DecodedTrustedContractCall) MarshalJSON() ([]byte, error) {
	return nil, core.ErrInvalidMessageEncoding
}
func (d *DecodedTrustedContractCall) UnmarshalJSON([]byte) error {
	if d != nil {
		*d = DecodedTrustedContractCall{}
	}
	return core.ErrInvalidMessageEncoding
}
func (d DecodedTrustedContractCall) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "DecodedTrustedContractCall{bytes:%d}", d.data.Len())
}
func (d DecodedTrustedContractCall) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("DecodedTrustedContractCall{bytes:%d}", d.data.Len()))
}
