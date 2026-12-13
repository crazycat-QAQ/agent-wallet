package evm

import (
	"bytes"
	"context"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/core/types"
)

// SignedPayloadCodec is public-data only, with fixed Type-2/SDK hash rules. No
// transaction/signer/hash cache is shared across calls or supplied by a caller.
type SignedPayloadCodec struct{ assembler ports.SignatureAssembler }

var _ ports.SignedPayloadCodec = (*SignedPayloadCodec)(nil)

func NewSignedPayloadCodec(assembler ports.SignatureAssembler) (*SignedPayloadCodec, error) {
	if nilSignatureDependency(assembler) {
		return nil, core.ErrInvalidArgument
	}
	return &SignedPayloadCodec{assembler: assembler}, nil
}
func (c *SignedPayloadCodec) valid(ctx context.Context) error {
	if e := validContext(ctx); e != nil {
		return e
	}
	if c == nil || nilSignatureDependency(c.assembler) {
		return core.ErrInvalidArgument
	}
	return nil
}

func (c *SignedPayloadCodec) BuildSignedPayload(ctx context.Context, p model.TransactionPlan, assembled model.AssembledTransaction) (model.SignedPayload, error) {
	if e := c.valid(ctx); e != nil {
		return model.SignedPayload{}, e
	}
	if assembled.Validate() != nil {
		return model.SignedPayload{}, core.ErrInvalidArgument
	}
	if !assembled.Plan().Equal(p) {
		return model.SignedPayload{}, core.ErrScopeMismatch
	}
	if e := c.assembler.Verify(ctx, p, assembled); e != nil {
		return model.SignedPayload{}, e
	}
	if e := validContext(ctx); e != nil {
		return model.SignedPayload{}, e
	}
	raw, _ := assembled.Bytes() // Bounded owned snapshot before SDK decoding.
	var tx types.Transaction
	if tx.UnmarshalBinary(raw) != nil {
		return model.SignedPayload{}, core.ErrInvalidArgument
	}
	id, e := planChainIDSDK(p)
	if e != nil {
		return model.SignedPayload{}, e
	}
	// A fresh SDK object is checked independently before hashing. Constructor
	// shape/earlier success/a dependency returning nil are not hash correctness.
	if e = checkSignedSDK(ctx, p, assembled.Signature(), &tx, id); e != nil {
		return model.SignedPayload{}, e
	}
	again, e := tx.MarshalBinary()
	if e != nil || !bytes.Equal(raw, again) {
		return model.SignedPayload{}, core.ErrInvalidArgument
	}
	// Transaction.Hash hashes the complete canonical signed Type-2 encoding,
	// including the prefix and signature. Never use Signer.Hash/PlanHash here.
	expected := model.NewTransactionHash([32]byte(tx.Hash()))
	result, e := model.NewSignedPayload(assembled, expected)
	if e != nil {
		return model.SignedPayload{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.SignedPayload{}, e
	}
	return result, nil
}
func (c *SignedPayloadCodec) VerifySignedPayload(ctx context.Context, p model.TransactionPlan, payload model.SignedPayload) error {
	if e := c.valid(ctx); e != nil {
		return e
	}
	if payload.Validate() != nil {
		return core.ErrInvalidArgument
	}
	expected, e := c.BuildSignedPayload(ctx, p, payload.Transaction())
	if e != nil {
		return e
	}
	if expected.ExpectedTxHash() != payload.ExpectedTxHash() {
		return core.ErrInvalidArgument
	}
	return validContext(ctx)
}
