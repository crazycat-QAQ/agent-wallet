package evm

import (
	"bytes"
	"context"
	"math/big"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// All SDK transaction/signer objects are private, fresh and synchronous. The
// builder never exposes SDK getters' borrowed data or caches a mutable SDK tx.
type EIP1559UnsignedCodec struct{}

var _ ports.EIP1559UnsignedCodec = EIP1559UnsignedCodec{}

func (EIP1559UnsignedCodec) BuildUnsigned(ctx context.Context, p model.TransactionPlan) (model.UnsignedTransaction, error) {
	if e := validContext(ctx); e != nil {
		return model.UnsignedTransaction{}, e
	}
	// A structurally hashable Plan is insufficient (notably for ERC20 ABI/details).
	if e := validateUnsignedPlanMeaning(ctx, p); e != nil {
		return model.UnsignedTransaction{}, e
	}
	tx, id, e := buildUnsignedSDK(p)
	if e != nil {
		return model.UnsignedTransaction{}, e
	}
	if e = checkUnsignedSDK(p, tx, id); e != nil {
		return model.UnsignedTransaction{}, e
	}
	// Explicit London support is not used as a transaction-type allowlist: Geth
	// also accepts older types. The separate exact Type-2 checks remain mandatory.
	signer := types.NewLondonSigner(new(big.Int).Set(id))
	digest := model.NewSigningDigest([32]byte(signer.Hash(tx)))
	encoded, e := tx.MarshalBinary()
	if e != nil || len(encoded) > model.MaxUnsignedTransactionBytes {
		return model.UnsignedTransaction{}, core.ErrInvalidArgument
	}
	// Decode only our own bounded output and verify SDK roundtrip/all fields.
	var restored types.Transaction
	if restored.UnmarshalBinary(encoded) != nil || checkUnsignedSDK(p, &restored, id) != nil {
		return model.UnsignedTransaction{}, core.ErrInvalidArgument
	}
	again, e := restored.MarshalBinary()
	if e != nil || !bytes.Equal(encoded, again) || signer.Hash(tx) != signer.Hash(&restored) {
		return model.UnsignedTransaction{}, core.ErrInvalidArgument
	}
	result, e := model.NewUnsignedTransaction(p, encoded, digest)
	if e != nil {
		return model.UnsignedTransaction{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.UnsignedTransaction{}, e
	}
	return result, nil
}
func (c EIP1559UnsignedCodec) BuildSigningDigest(ctx context.Context, p model.TransactionPlan) (model.SigningDigest, error) {
	tx, e := c.BuildUnsigned(ctx, p)
	if e != nil {
		return model.SigningDigest{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.SigningDigest{}, e
	}
	return tx.SigningDigest(), nil
}
func (c EIP1559UnsignedCodec) VerifyUnsigned(ctx context.Context, p model.TransactionPlan, u model.UnsignedTransaction) error {
	if e := validContext(ctx); e != nil {
		return e
	}
	if u.Validate() != nil {
		return core.ErrInvalidArgument
	}
	// Business metadata, From, operation kind and accounting mode are not encoded
	// in an EVM digest. Equal includes those fields, even for identical wire bytes.
	if !u.Plan().Equal(p) {
		return core.ErrScopeMismatch
	}
	expected, e := c.BuildUnsigned(ctx, p)
	if e != nil {
		return e
	}
	actualBytes, _ := u.Bytes()
	expectedBytes, _ := expected.Bytes()
	if !bytes.Equal(actualBytes, expectedBytes) || u.SigningDigest() != expected.SigningDigest() {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}
func validateUnsignedPlanMeaning(ctx context.Context, p model.TransactionPlan) error {
	if p.ValidateStructure() != nil || p.TransactionType() != model.EIP1559TransactionType {
		return core.ErrInvalidArgument
	}
	switch p.OperationKind() {
	case model.NativeTransfer:
		_, e := (NativeTransferCodec{}).Decode(ctx, p)
		return e
	case model.ERC20Transfer:
		_, e := (ERC20TransferCodec{}).Decode(ctx, p)
		return e
	case model.TrustedContractCall:
		_, e := (TrustedContractCallCodec{}).Decode(ctx, p)
		return e
	default:
		return core.ErrInvalidArgument
	}
}
func asSDKUint(v model.Uint256) (*big.Int, error) {
	b, e := v.Bytes32()
	if e != nil {
		return nil, e
	}
	return new(big.Int).SetBytes(b[:]), nil
}
func planChainIDSDK(p model.TransactionPlan) (*big.Int, error) {
	parsed, e := model.ParseUint256(p.Header().Binding.Selection.Chain.Reference)
	if e != nil || parsed.IsZero() {
		return nil, core.ErrInvalidArgument
	}
	return asSDKUint(parsed)
}
func buildUnsignedSDK(p model.TransactionPlan) (*types.Transaction, *big.Int, error) {
	id, e := planChainIDSDK(p)
	if e != nil {
		return nil, nil, e
	}
	params := p.Parameters()
	nonce, e := params.Nonce.Uint64()
	if e != nil {
		return nil, nil, e
	}
	gas, e := params.GasLimit.Uint64()
	if e != nil {
		return nil, nil, e
	}
	fee, e := asSDKUint(params.MaxFeePerGas)
	if e != nil {
		return nil, nil, e
	}
	tip, e := asSDKUint(params.MaxPriorityFeePerGas)
	if e != nil {
		return nil, nil, e
	}
	value, e := asSDKUint(p.Value())
	if e != nil {
		return nil, nil, e
	}
	to, e := p.To().Bytes20()
	if e != nil {
		return nil, nil, e
	}
	data, e := p.Data().Bytes()
	if e != nil {
		return nil, nil, e
	}
	address := common.Address(to)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: new(big.Int).Set(id), Nonce: nonce, GasTipCap: tip, GasFeeCap: fee, Gas: gas, To: &address, Value: value, Data: data, AccessList: types.AccessList{}})
	return tx, id, nil
}

// Shared independent field comparison. No signer/hash equivalence is used as a
// substitute for checking the actual fields against the expected business Plan.
func checkEIP1559FieldsSDK(p model.TransactionPlan, tx *types.Transaction, id *big.Int) error {
	if tx == nil || id == nil || id.Sign() <= 0 || tx.Type() != types.DynamicFeeTxType || len(tx.AccessList()) != 0 || tx.To() == nil {
		return core.ErrInvalidArgument
	}
	expectedChain, e := planChainIDSDK(p)
	if e != nil {
		return e
	}
	if id.Cmp(expectedChain) != 0 {
		return core.ErrInvalidArgument
	}
	params := p.Parameters()
	nonce, e := params.Nonce.Uint64()
	if e != nil {
		return e
	}
	gas, e := params.GasLimit.Uint64()
	if e != nil {
		return e
	}
	to, e := p.To().Bytes20()
	if e != nil {
		return e
	}
	fee, e := asSDKUint(params.MaxFeePerGas)
	if e != nil {
		return e
	}
	tip, e := asSDKUint(params.MaxPriorityFeePerGas)
	if e != nil {
		return e
	}
	value, e := asSDKUint(p.Value())
	if e != nil {
		return e
	}
	data, e := p.Data().Bytes()
	if e != nil {
		return e
	}
	if tx.ChainId().Cmp(id) != 0 || tx.Nonce() != nonce || tx.Gas() != gas || *tx.To() != common.Address(to) || tx.Value().Cmp(value) != 0 || tx.GasFeeCap().Cmp(fee) != 0 || tx.GasTipCap().Cmp(tip) != 0 || !bytes.Equal(tx.Data(), data) {
		return core.ErrInvalidArgument
	}
	return nil
}
func checkUnsignedSDK(p model.TransactionPlan, tx *types.Transaction, id *big.Int) error {
	if e := checkEIP1559FieldsSDK(p, tx, id); e != nil {
		return e
	}
	v, r, s := tx.RawSignatureValues()
	if v == nil || r == nil || s == nil || v.Sign() != 0 || r.Sign() != 0 || s.Sign() != 0 {
		return core.ErrInvalidArgument
	}
	return nil
}
