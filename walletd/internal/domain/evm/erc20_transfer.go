package evm

import (
	"fmt"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// Fixed ABI argument values, not a transport body or proof of execution.
type ERC20TransferArguments struct {
	Recipient Address
	Amount    Uint256
}

func (a ERC20TransferArguments) Validate() error {
	if a.Recipient.Validate() != nil || a.Amount.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

// Trusted internal snapshots; never accept Source/Capabilities from an agent.
type ERC20TransferPreparation struct {
	Intent       ERC20TransferIntent
	Source       address.Record
	Capabilities chain.KeyCapabilities
	Parameters   EIP1559Parameters
}

func (q ERC20TransferPreparation) Validate() error {
	if q.Intent.Validate() != nil {
		return core.ErrInvalidArgument
	}
	f := q.Intent.Fields()
	return validatePreparation(f.Scope, q.Source, q.Capabilities, q.Parameters, f.Fees)
}

// DecodedERC20Transfer carries parsed token units and the separate chosen native
// gas parameters. It does not add token Amount to native gas, assert token code
// behavior, or prove that an on-chain transfer succeeded. ABI parsing is adapter
// owned; this constructor only validates public facts and creates no permission.
type DecodedERC20Transfer struct {
	header     PlanHeader
	parameters EIP1559Parameters
	contract   Address
	arguments  ERC20TransferArguments
}

func NewDecodedERC20Transfer(h PlanHeader, p EIP1559Parameters, contract Address, args ERC20TransferArguments) (DecodedERC20Transfer, error) {
	d := DecodedERC20Transfer{header: h, parameters: p, contract: contract, arguments: args}
	if e := d.Validate(); e != nil {
		return DecodedERC20Transfer{}, e
	}
	return d, nil
}
func (d DecodedERC20Transfer) Validate() error {
	if d.header.Validate() != nil || validateBaseParameters(d.parameters) != nil || d.contract.Validate() != nil || d.arguments.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}
func (d DecodedERC20Transfer) Header() PlanHeader            { return d.header }
func (d DecodedERC20Transfer) Parameters() EIP1559Parameters { return d.parameters }
func (d DecodedERC20Transfer) TokenContract() Address        { return d.contract }
func (d DecodedERC20Transfer) Recipient() Address            { return d.arguments.Recipient }
func (d DecodedERC20Transfer) Amount() Uint256               { return d.arguments.Amount }
func (DecodedERC20Transfer) OperationKind() OperationKind    { return ERC20Transfer }
func (DecodedERC20Transfer) AccountingMode() AccountingMode  { return TransferAccounting }
func (DecodedERC20Transfer) MarshalJSON() ([]byte, error)    { return nil, core.ErrInvalidMessageEncoding }
func (d *DecodedERC20Transfer) UnmarshalJSON([]byte) error {
	if d != nil {
		*d = DecodedERC20Transfer{}
	}
	return core.ErrInvalidMessageEncoding
}
func (DecodedERC20Transfer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("DecodedERC20Transfer{EVM_ERC20_TRANSFER}"))
}
func (DecodedERC20Transfer) LogValue() slog.Value {
	return slog.StringValue("DecodedERC20Transfer{EVM_ERC20_TRANSFER}")
}
