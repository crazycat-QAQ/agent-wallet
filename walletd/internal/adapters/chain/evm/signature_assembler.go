package evm

import (
	"bytes"
	"context"
	"math/big"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/core/types"
)

// SignatureAssembler owns no mutable SDK object or private material. The fixed
// signature adapter is supplied by trusted composition, never request options.
type SignatureAssembler struct{ signatures ports.SignatureAdapter }

var _ ports.SignatureAssembler = (*SignatureAssembler)(nil)

func NewSignatureAssembler(signatures ports.SignatureAdapter) (*SignatureAssembler, error) {
	if nilSignatureDependency(signatures) {
		return nil, core.ErrInvalidArgument
	}
	return &SignatureAssembler{signatures: signatures}, nil
}
func (a *SignatureAssembler) valid(ctx context.Context) error {
	if e := validContext(ctx); e != nil {
		return e
	}
	if a == nil || nilSignatureDependency(a.signatures) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (a *SignatureAssembler) Assemble(ctx context.Context, p model.TransactionPlan, signature model.TransactionSignature) (model.AssembledTransaction, error) {
	if e := a.valid(ctx); e != nil {
		return model.AssembledTransaction{}, e
	}
	if p.ValidateStructure() != nil || signature.Validate() != nil {
		return model.AssembledTransaction{}, core.ErrInvalidArgument
	}
	if !signature.Plan().Equal(p) {
		return model.AssembledTransaction{}, core.ErrScopeMismatch
	}
	tx, id, e := buildUnsignedSDK(p)
	if e != nil {
		return model.AssembledTransaction{}, e
	}
	if e = checkUnsignedSDK(p, tx, id); e != nil {
		return model.AssembledTransaction{}, e
	}
	signer := types.NewLondonSigner(new(big.Int).Set(id))
	digest, _ := signature.SigningDigest().Bytes32()
	if [32]byte(signer.Hash(tx)) != digest {
		return model.AssembledTransaction{}, core.ErrSigningInputMismatch
	}
	compact, _ := signature.Compact()
	signed, e := tx.WithSignature(signer, compact[:])
	if e != nil {
		return model.AssembledTransaction{}, core.ErrSignatureInvalid
	}
	encoded, e := signed.MarshalBinary()
	if e != nil || len(encoded) > model.MaxAssembledTransactionBytes {
		return model.AssembledTransaction{}, core.ErrInvalidArgument
	}
	result, e := model.NewAssembledTransaction(signature, encoded)
	if e != nil {
		return model.AssembledTransaction{}, e
	}
	// The same public verifier checks the ACTUAL serialized output. No artifact
	// escapes on verification/cancellation failure, even after WithSignature.
	if e = a.Verify(ctx, p, result); e != nil {
		return model.AssembledTransaction{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.AssembledTransaction{}, e
	}
	return result, nil
}
func (a *SignatureAssembler) Verify(ctx context.Context, p model.TransactionPlan, candidate model.AssembledTransaction) error {
	if e := a.valid(ctx); e != nil {
		return e
	}
	if candidate.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if !candidate.Plan().Equal(p) {
		return core.ErrScopeMismatch
	}
	signature := candidate.Signature()
	sender, e := a.signatures.RecoverSender(ctx, p, signature)
	if e != nil {
		return e
	}
	if e = validContext(ctx); e != nil {
		return e
	}
	if sender != p.Parameters().From {
		return core.ErrSignatureInvalid
	}
	encoded, _ := candidate.Bytes() // Shape bounded before this copy/SDK decoding.
	var decoded types.Transaction
	if decoded.UnmarshalBinary(encoded) != nil {
		return core.ErrInvalidArgument
	}
	id, e := planChainIDSDK(p)
	if e != nil {
		return e
	}
	if e = checkSignedSDK(ctx, p, signature, &decoded, id); e != nil {
		return e
	}
	again, e := decoded.MarshalBinary()
	if e != nil || !bytes.Equal(encoded, again) {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}

// Called on freshly decoded transactions, so no borrowed SDK object or cached
// Sender result supplied by another component can substitute for verification.
func checkSignedSDK(ctx context.Context, p model.TransactionPlan, signature model.TransactionSignature, tx *types.Transaction, id *big.Int) error {
	if e := validContext(ctx); e != nil {
		return e
	}
	if signature.Validate() != nil || !signature.Plan().Equal(p) {
		return core.ErrScopeMismatch
	}
	// Independently recheck branch semantics, including exact ERC20 ABI/details.
	if e := validateUnsignedPlanMeaning(ctx, p); e != nil {
		return e
	}
	if e := checkEIP1559FieldsSDK(p, tx, id); e != nil {
		return e
	}
	r, s, parity, _ := signature.Components()
	vv, rr, ss := tx.RawSignatureValues()
	if vv == nil || rr == nil || ss == nil || vv.Cmp(new(big.Int).SetUint64(uint64(parity))) != 0 ||
		rr.Cmp(new(big.Int).SetBytes(r[:])) != 0 || ss.Cmp(new(big.Int).SetBytes(s[:])) != 0 {
		return core.ErrSignatureInvalid
	}
	signer := types.NewLondonSigner(new(big.Int).Set(id))
	digest, _ := signature.SigningDigest().Bytes32()
	if [32]byte(signer.Hash(tx)) != digest {
		return core.ErrSigningInputMismatch
	}
	public := signature.PublicKey()
	address, e := (PublicKeyAddressCodec{}).FromPublicKey(ctx, public[:])
	if e != nil {
		return e
	}
	if address != p.Parameters().From {
		return core.ErrSignatureInvalid
	}
	// Sender enforces scalar ranges/low-S and actual transaction recovery. Exact
	// R/S/yParity equality above also rejects a different otherwise-valid signature.
	sender, e := types.Sender(signer, tx)
	if e != nil || model.NewAddress([20]byte(sender)) != address {
		return core.ErrSignatureInvalid
	}
	return validContext(ctx)
}
