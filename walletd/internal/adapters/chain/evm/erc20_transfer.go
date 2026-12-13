package evm

import (
	"bytes"
	"context"
	"math/big"
	"strings"
	"sync"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

const erc20TransferDataBytes = 4 + 32 + 32

// Private immutable SDK schema, never supplied by a request or returned through
// a port. Parse once; all operations below read it and own their output buffers.
var fixedERC20TransferABI = sync.OnceValues(func() (abi.ABI, error) {
	parsed, e := abi.JSON(strings.NewReader(`[{"type":"function","name":"transfer","stateMutability":"nonpayable","inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[{"name":"ok","type":"bool"}]}]`))
	if e != nil {
		return abi.ABI{}, core.ErrInvalidArgument
	}
	m, ok := parsed.Methods["transfer"]
	if !ok || len(parsed.Methods) != 1 || m.Sig != "transfer(address,uint256)" || len(m.ID) != 4 || len(m.Inputs) != 2 || m.Inputs[0].Type.T != abi.AddressTy || m.Inputs[1].Type.T != abi.UintTy || m.Inputs[1].Type.Size != 256 {
		return abi.ABI{}, core.ErrInvalidArgument
	}
	return parsed, nil
})

type ERC20TransferCodec struct{}

var _ ports.ERC20TransferCodec = ERC20TransferCodec{}

func (ERC20TransferCodec) EncodeTransfer(ctx context.Context, args model.ERC20TransferArguments) (model.Calldata, error) {
	if e := validContext(ctx); e != nil {
		return model.Calldata{}, e
	}
	if e := args.Validate(); e != nil {
		return model.Calldata{}, e
	}
	contract, e := fixedERC20TransferABI()
	if e != nil {
		return model.Calldata{}, e
	}
	to, _ := args.Recipient.Bytes20()
	value, _ := args.Amount.Bytes32()
	// The domain's initialized uint256 cannot be negative or exceed 256 bits.
	// Never let ABI.Pack silently truncate an unbounded caller-supplied big.Int.
	raw, e := contract.Pack("transfer", common.Address(to), new(big.Int).SetBytes(value[:]))
	if e != nil || len(raw) != erc20TransferDataBytes || !bytes.Equal(raw[:4], contract.Methods["transfer"].ID) {
		return model.Calldata{}, core.ErrInvalidArgument
	}
	data, e := model.NewCalldata(raw)
	if e != nil {
		return model.Calldata{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.Calldata{}, e
	}
	return data, nil
}
func (ERC20TransferCodec) DecodeTransfer(ctx context.Context, data model.Calldata) (model.ERC20TransferArguments, error) {
	if e := validContext(ctx); e != nil {
		return model.ERC20TransferArguments{}, e
	}
	if data.Validate() != nil || data.Len() != erc20TransferDataBytes {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	// Bound before taking a byte snapshot or entering the SDK.
	raw, _ := data.Bytes()
	contract, e := fixedERC20TransferABI()
	if e != nil {
		return model.ERC20TransferArguments{}, e
	}
	method, e := contract.MethodById(raw[:4])
	if e != nil || method.Sig != "transfer(address,uint256)" || len(method.Inputs) != 2 {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	values, e := method.Inputs.Unpack(raw[4:])
	if e != nil || len(values) != 2 {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	to, ok := values[0].(common.Address)
	if !ok {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	amount, ok := values[1].(*big.Int)
	if !ok || amount == nil || amount.Sign() < 0 || amount.BitLen() > 256 {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	// Geth accepts trailing data and nonzero high address padding. Exact width
	// above and canonical SDK re-encoding here reject every such alias.
	canonical, e := contract.Pack("transfer", to, amount)
	if e != nil || !bytes.Equal(canonical, raw) {
		return model.ERC20TransferArguments{}, core.ErrInvalidArgument
	}
	var value [32]byte
	amount.FillBytes(value[:])
	args := model.ERC20TransferArguments{Recipient: model.NewAddress([20]byte(to)), Amount: model.Uint256FromBytes(value)}
	if e = validContext(ctx); e != nil {
		return model.ERC20TransferArguments{}, e
	}
	return args, nil
}
func (c ERC20TransferCodec) Canonicalize(ctx context.Context, q model.ERC20TransferPreparation) (model.TransactionPlan, error) {
	if e := validContext(ctx); e != nil {
		return model.TransactionPlan{}, e
	}
	if e := q.Validate(); e != nil {
		return model.TransactionPlan{}, e
	}
	h, e := resolvedPlanHeader(ctx, q.Source, q.Parameters)
	if e != nil {
		return model.TransactionPlan{}, e
	}
	f := q.Intent.Fields()
	data, e := c.EncodeTransfer(ctx, model.ERC20TransferArguments{Recipient: f.To, Amount: f.Amount})
	if e != nil {
		return model.TransactionPlan{}, e
	}
	p, e := model.NewERC20TransferPlan(h, q.Parameters, model.ERC20TransferPlanFields{TokenContract: f.TokenContract, Recipient: f.To, Amount: f.Amount, Data: data})
	if e != nil {
		return model.TransactionPlan{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.TransactionPlan{}, e
	}
	return p, nil
}
func (c ERC20TransferCodec) Decode(ctx context.Context, p model.TransactionPlan) (model.DecodedERC20Transfer, error) {
	if e := validContext(ctx); e != nil {
		return model.DecodedERC20Transfer{}, e
	}
	if p.ValidateStructure() != nil || p.OperationKind() != model.ERC20Transfer || p.TransactionType() != model.EIP1559TransactionType || p.AccountingMode() != model.TransferAccounting || !p.Value().IsZero() {
		return model.DecodedERC20Transfer{}, core.ErrInvalidArgument
	}
	f, e := p.ERC20Transfer()
	if e != nil {
		return model.DecodedERC20Transfer{}, e
	}
	args, e := c.DecodeTransfer(ctx, f.Data)
	if e != nil {
		return model.DecodedERC20Transfer{}, e
	}
	if args.Recipient != f.Recipient || args.Amount != f.Amount {
		return model.DecodedERC20Transfer{}, core.ErrInvalidArgument
	}
	d, e := model.NewDecodedERC20Transfer(p.Header(), p.Parameters(), f.TokenContract, args)
	if e != nil {
		return model.DecodedERC20Transfer{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.DecodedERC20Transfer{}, e
	}
	return d, nil
}
func (c ERC20TransferCodec) Verify(ctx context.Context, q model.ERC20TransferPreparation, p model.TransactionPlan) error {
	expected, e := c.Canonicalize(ctx, q)
	if e != nil {
		return e
	}
	actual, e := c.Decode(ctx, p)
	if e != nil {
		return e
	}
	if actual.Header() != expected.Header() {
		return core.ErrScopeMismatch
	}
	f, _ := expected.ERC20Transfer()
	if actual.Parameters() != expected.Parameters() || actual.TokenContract() != f.TokenContract || actual.Recipient() != f.Recipient || actual.Amount() != f.Amount || !p.Data().Equal(expected.Data()) {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}
