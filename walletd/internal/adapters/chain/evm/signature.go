package evm

import (
	"context"
	"math/big"
	"reflect"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	"github.com/ethereum/go-ethereum/core/types"
)

// SignatureAdapter has fixed Type-2 rules. Dependencies are trusted composition
// components, never request options. It has no private-key/signing dependency.
type SignatureAdapter struct {
	plans    ports.PlanCodec
	verifier signingports.SignatureVerifier
}

var _ ports.SignatureAdapter = (*SignatureAdapter)(nil)

func NewSignatureAdapter(plans ports.PlanCodec, verifier signingports.SignatureVerifier) (*SignatureAdapter, error) {
	if nilSignatureDependency(plans) || nilSignatureDependency(verifier) {
		return nil, core.ErrInvalidArgument
	}
	return &SignatureAdapter{plans: plans, verifier: verifier}, nil
}

func nilSignatureDependency(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
func (a *SignatureAdapter) valid(ctx context.Context) error {
	if e := validContext(ctx); e != nil {
		return e
	}
	if a == nil || nilSignatureDependency(a.plans) || nilSignatureDependency(a.verifier) {
		return core.ErrInvalidArgument
	}
	return nil
}

func (a *SignatureAdapter) AdaptSignature(ctx context.Context, p model.TransactionPlan, result signing.SignatureResult) (model.TransactionSignature, error) {
	if e := a.valid(ctx); e != nil {
		return model.TransactionSignature{}, e
	}
	var shape error
	if result.Input.BackendID == wallet.MPCBackendID {
		shape = result.ValidateMPCFor(result.Input)
	} else {
		shape = result.ValidateFor(result.Input)
	}
	if shape != nil {
		return model.TransactionSignature{}, core.ErrSigningInputMismatch
	}
	digest, e := a.checkPlan(ctx, p, result.Input)
	if e != nil {
		return model.TransactionSignature{}, e
	}
	if _, e = a.recover(ctx, p, digest, result.PublicKey, result.Signature); e != nil {
		return model.TransactionSignature{}, e
	}
	v, e := model.NewTransactionSignature(p, digest, result.PublicKey, result.Signature)
	if e != nil {
		return model.TransactionSignature{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.TransactionSignature{}, e
	}
	return v, nil
}

// CheckMPCPlan binds a verified local child point to the actual Type-2 Plan
// before either party enters CMP. The caller supplies its verified approval.
func (a *SignatureAdapter) CheckMPCPlan(ctx context.Context, p model.TransactionPlan, input signing.ApprovedSigningInput, rootHash [32]byte, public [33]byte) error {
	if e := a.valid(ctx); e != nil {
		return e
	}
	if input.ValidateMPC() != nil || p.Header().Binding.RootIdentityHash != rootHash {
		return core.ErrSigningInputMismatch
	}
	if _, e := a.checkPlan(ctx, p, input); e != nil {
		return e
	}
	from, e := (PublicKeyAddressCodec{}).FromPublicKey(ctx, public[:])
	if e != nil || from != p.Parameters().From {
		return core.ErrSigningInputMismatch
	}
	return ctx.Err()
}
func (a *SignatureAdapter) checkPlan(ctx context.Context, p model.TransactionPlan, input signing.ApprovedSigningInput) (model.SigningDigest, error) {
	if p.ValidateStructure() != nil {
		return model.SigningDigest{}, core.ErrSigningInputMismatch
	}
	b := p.Header().Binding
	if input.Root.Ref != b.Wallet || input.Root.KeyRef != b.KeyRef || input.BackendID != b.BackendID ||
		input.ChainID != b.Selection.Chain.Reference || input.DerivationPath.String() != b.DerivationPath {
		return model.SigningDigest{}, core.ErrSigningInputMismatch
	}
	digest, e := (EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, p)
	if e != nil {
		return model.SigningDigest{}, e
	}
	value, _ := digest.Bytes32()
	hash, e := a.plans.HashPlan(p)
	if e != nil {
		return model.SigningDigest{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.SigningDigest{}, e
	}
	// The EVM digest omits From and business ownership/operation metadata. Both
	// commitments must match; a valid signature alone cannot bind those fields.
	if input.SigningDigest != value || input.PlanHash != [32]byte(hash) {
		return model.SigningDigest{}, core.ErrSigningInputMismatch
	}
	return digest, nil
}

func (a *SignatureAdapter) RecoverSender(ctx context.Context, p model.TransactionPlan, v model.TransactionSignature) (model.Address, error) {
	if e := a.valid(ctx); e != nil {
		return model.Address{}, e
	}
	if v.Validate() != nil {
		return model.Address{}, core.ErrInvalidArgument
	}
	if !v.Plan().Equal(p) {
		return model.Address{}, core.ErrScopeMismatch
	}
	digest, e := (EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, p)
	if e != nil {
		return model.Address{}, e
	}
	if digest != v.SigningDigest() {
		return model.Address{}, core.ErrSigningInputMismatch
	}
	sig, _ := v.Compact()
	return a.recover(ctx, p, digest, v.PublicKey(), sig)
}

func (a *SignatureAdapter) recover(ctx context.Context, p model.TransactionPlan, digest model.SigningDigest, public [33]byte, sig [65]byte) (model.Address, error) {
	value, e := digest.Bytes32()
	if e != nil {
		return model.Address{}, e
	}
	// Reuse the existing secp256k1 verifier: R/S range, low-S, curve point,
	// recovery ID 0/1 and full recovered-key agreement. Never normalize high-S,
	// guess V from 27/28, or try both IDs until an expected address is found.
	if e = a.verifier.Verify(ctx, value, public, sig); e != nil {
		return model.Address{}, e
	}
	if e = validContext(ctx); e != nil {
		return model.Address{}, e
	}
	address, e := (PublicKeyAddressCodec{}).FromPublicKey(ctx, public[:])
	if e != nil {
		return model.Address{}, e
	}
	if address != p.Parameters().From {
		return model.Address{}, core.ErrSignatureInvalid
	}
	tx, id, e := buildUnsignedSDK(p)
	if e != nil || checkUnsignedSDK(p, tx, id) != nil {
		return model.Address{}, core.ErrInvalidArgument
	}
	signer := types.NewLondonSigner(new(big.Int).Set(id))
	if [32]byte(signer.Hash(tx)) != value {
		return model.Address{}, core.ErrSigningInputMismatch
	}
	// WithSignature alone parses scalars without proving their validity. Sender
	// performs the independent transaction-rule recovery (including low-S).
	signed, e := tx.WithSignature(signer, sig[:])
	if e != nil {
		return model.Address{}, core.ErrSignatureInvalid
	}
	v, r, s := signed.RawSignatureValues()
	if signed.Type() != types.DynamicFeeTxType || v == nil || r == nil || s == nil ||
		v.Cmp(new(big.Int).SetUint64(uint64(sig[64]))) != 0 ||
		r.Cmp(new(big.Int).SetBytes(sig[:32])) != 0 || s.Cmp(new(big.Int).SetBytes(sig[32:64])) != 0 ||
		[32]byte(signer.Hash(signed)) != value {
		return model.Address{}, core.ErrSignatureInvalid
	}
	sender, e := types.Sender(signer, signed)
	if e != nil || model.NewAddress([20]byte(sender)) != address {
		return model.Address{}, core.ErrSignatureInvalid
	}
	if e = validContext(ctx); e != nil {
		return model.Address{}, e
	}
	return address, nil
}
