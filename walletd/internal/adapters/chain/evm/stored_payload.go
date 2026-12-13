package evm

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

type StoredPayloadVerifier struct {
	assembler ports.SignatureAssembler
	payloads  ports.SignedPayloadCodec
}

func NewStoredPayloadVerifier(a ports.SignatureAssembler, p ports.SignedPayloadCodec) (*StoredPayloadVerifier, error) {
	if a == nil || p == nil {
		return nil, core.ErrInvalidArgument
	}
	return &StoredPayloadVerifier{a, p}, nil
}
func (v *StoredPayloadVerifier) VerifyStored(ctx context.Context, p model.TransactionPlan, pub [33]byte, sig [65]byte, raw []byte) (model.TransactionHash, error) {
	d, e := (EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, p)
	if e != nil {
		return model.TransactionHash{}, e
	}
	signature, e := model.NewTransactionSignature(p, d, pub, sig)
	if e != nil {
		return model.TransactionHash{}, e
	}
	tx, e := model.NewAssembledTransaction(signature, raw)
	if e != nil {
		return model.TransactionHash{}, e
	}
	if e = v.assembler.Verify(ctx, p, tx); e != nil {
		return model.TransactionHash{}, e
	}
	out, e := v.payloads.BuildSignedPayload(ctx, p, tx)
	if e != nil {
		return model.TransactionHash{}, e
	}
	return out.ExpectedTxHash(), nil
}
