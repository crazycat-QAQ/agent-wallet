package evm

import (
	"fmt"
	"log/slog"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type AccountingMode string

const (
	TransferAccounting   AccountingMode = "transfer"
	OuterTransactionOnly AccountingMode = "outer_transaction_only"
)

type NativeTransferPlanFields struct {
	To     Address
	Amount Uint256
}
type ERC20TransferPlanFields struct {
	TokenContract Address
	Recipient     Address
	Amount        Uint256
	Data          Calldata
}
type TrustedContractCallPlanFields struct {
	ContractAddress Address
	NativeValue     Uint256
	Data            Calldata
}

// TransactionPlan owns a closed EVM operation branch. It is an unsigned public
// plan commitment, NOT a semantically verified/authorized signing capability.
// ERC20 ABI/Intent equivalence must be independently verified in steps 6/7
// before Policy/Gate; a successful hash or structural decode is not that proof.
type TransactionPlan struct {
	header     PlanHeader
	parameters EIP1559Parameters
	kind       OperationKind
	to         Address
	value      Uint256
	data       Calldata
	recipient  Address
	amount     Uint256
}

func NewNativeTransferPlan(h PlanHeader, p EIP1559Parameters, f NativeTransferPlanFields) (TransactionPlan, error) {
	empty, _ := NewCalldata(nil)
	plan := TransactionPlan{header: h, parameters: p, kind: NativeTransfer, to: f.To, value: f.Amount, data: empty, recipient: f.To, amount: f.Amount}
	return checkedPlan(plan)
}
func NewERC20TransferPlan(h PlanHeader, p EIP1559Parameters, f ERC20TransferPlanFields) (TransactionPlan, error) {
	plan := TransactionPlan{header: h, parameters: p, kind: ERC20Transfer, to: f.TokenContract, value: Uint256FromBytes([32]byte{}), data: f.Data, recipient: f.Recipient, amount: f.Amount}
	return checkedPlan(plan)
}
func NewTrustedContractCallPlan(h PlanHeader, p EIP1559Parameters, f TrustedContractCallPlanFields) (TransactionPlan, error) {
	plan := TransactionPlan{header: h, parameters: p, kind: TrustedContractCall, to: f.ContractAddress, value: f.NativeValue, data: f.Data}
	return checkedPlan(plan)
}
func checkedPlan(p TransactionPlan) (TransactionPlan, error) {
	if err := p.ValidateStructure(); err != nil {
		return TransactionPlan{}, err
	}
	return p, nil
}

func (p TransactionPlan) ValidateStructure() error {
	if p.parameters.Quote.ValidateFor(p.parameters, p.header.Binding.Selection.Chain.Reference, p.value) != nil || !p.parameters.Units.validFor(p.parameters.FeeContract, p.kind) || p.header.Validate() != nil || p.parameters.Validate() != nil || p.to.Validate() != nil || p.data.Validate() != nil || validateNativeOutlay(p.value, p.parameters.fees()) != nil {
		return domaincore.ErrInvalidArgument
	}
	switch p.kind {
	case NativeTransfer:
		if p.recipient != p.to || p.amount.Validate() != nil || p.amount != p.value || p.data.Len() != 0 {
			return domaincore.ErrInvalidArgument
		}
	case ERC20Transfer:
		// Structural ABI width only, not selector/argument semantic verification.
		if !p.value.IsZero() || p.recipient.Validate() != nil || p.amount.Validate() != nil || p.data.Len() != 68 {
			return domaincore.ErrInvalidArgument
		}
	case TrustedContractCall:
		if p.recipient != (Address{}) || p.amount != (Uint256{}) {
			return domaincore.ErrInvalidArgument
		}
	default:
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (p TransactionPlan) Header() PlanHeader            { return p.header }
func (p TransactionPlan) Parameters() EIP1559Parameters { return p.parameters }
func (p TransactionPlan) OperationKind() OperationKind  { return p.kind }
func (p TransactionPlan) TransactionType() uint64       { return EIP1559TransactionType }
func (p TransactionPlan) To() Address                   { return p.to }
func (p TransactionPlan) Value() Uint256                { return p.value }
func (p TransactionPlan) Data() Calldata                { return p.data }
func (p TransactionPlan) AccountingMode() AccountingMode {
	switch p.kind {
	case NativeTransfer, ERC20Transfer:
		return TransferAccounting
	case TrustedContractCall:
		return OuterTransactionOnly
	default:
		return ""
	}
}
func (p TransactionPlan) NativeTransfer() (NativeTransferPlanFields, error) {
	if p.kind != NativeTransfer || p.ValidateStructure() != nil {
		return NativeTransferPlanFields{}, domaincore.ErrInvalidArgument
	}
	return NativeTransferPlanFields{To: p.to, Amount: p.amount}, nil
}
func (p TransactionPlan) ERC20Transfer() (ERC20TransferPlanFields, error) {
	if p.kind != ERC20Transfer || p.ValidateStructure() != nil {
		return ERC20TransferPlanFields{}, domaincore.ErrInvalidArgument
	}
	return ERC20TransferPlanFields{TokenContract: p.to, Recipient: p.recipient, Amount: p.amount, Data: p.data}, nil
}
func (p TransactionPlan) TrustedContractCall() (TrustedContractCallPlanFields, error) {
	if p.kind != TrustedContractCall || p.ValidateStructure() != nil {
		return TrustedContractCallPlanFields{}, domaincore.ErrInvalidArgument
	}
	return TrustedContractCallPlanFields{ContractAddress: p.to, NativeValue: p.value, Data: p.data}, nil
}

// Only the explicit versioned PlanCodec can publish/parse a complete Plan.
func (TransactionPlan) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrInvalidMessageEncoding
}
func (p *TransactionPlan) UnmarshalJSON([]byte) error {
	if p != nil {
		*p = TransactionPlan{}
	}
	return domaincore.ErrInvalidMessageEncoding
}
func (p TransactionPlan) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "EVMTransactionPlan{", p.kind, "}")
}
func (p TransactionPlan) LogValue() slog.Value { return slog.StringValue(fmt.Sprintf("%v", p)) }

// Equal compares the entire immutable business value, including metadata and
// branch/accounting semantics that Ethereum's transaction digest does not encode.
// Equality includes explicit presence states and does not replace validation.
func (p TransactionPlan) Equal(other TransactionPlan) bool {
	return p.header == other.header && p.parameters == other.parameters && p.kind == other.kind && p.to == other.to && p.value == other.value && p.data.Equal(other.data) && p.recipient == other.recipient && p.amount == other.amount
}
