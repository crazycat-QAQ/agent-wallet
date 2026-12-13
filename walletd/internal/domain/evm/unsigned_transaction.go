package evm

import (
	"bytes"
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// This is a project v1 allocation bound, not a network consensus size limit.
// It covers 64 KiB calldata plus bounded Type-2 fields and zero V/R/S slots.
const MaxUnsignedTransactionBytes = MaxCalldataBytes + 512

// SigningDigest is an initialized EVM transaction digest, distinct from a
// business PlanHash/TxHash. Explicit 32 zero bytes remain a valid digest value;
// this is not a private scalar or an approval/signing capability.
type SigningDigest struct {
	value [32]byte
	set   bool
}

func NewSigningDigest(value [32]byte) SigningDigest { return SigningDigest{value: value, set: true} }
func (d SigningDigest) Validate() error {
	if !d.set {
		return core.ErrInvalidArgument
	}
	return nil
}
func (d SigningDigest) Bytes32() ([32]byte, error) {
	if e := d.Validate(); e != nil {
		return [32]byte{}, e
	}
	return d.value, nil
}
func (SigningDigest) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (d *SigningDigest) UnmarshalJSON([]byte) error {
	if d != nil {
		*d = SigningDigest{}
	}
	return core.ErrInvalidMessageEncoding
}
func (SigningDigest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("EVMSigningDigest{bytes:32}"))
}
func (SigningDigest) LogValue() slog.Value { return slog.StringValue("EVMSigningDigest{bytes:32}") }

// UnsignedTransaction owns a full business Plan snapshot, SDK serialization with
// zero V/R/S, and its transaction signing digest. Bytes are internal unsigned
// material, not a signed/broadcastable payload or the nine-field signing preimage.
// Validate is shape-only; the fixed codec must verify the wire/digest/semantics.
type UnsignedTransaction struct {
	plan    TransactionPlan
	encoded []byte
	digest  SigningDigest
}

func NewUnsignedTransaction(plan TransactionPlan, encoded []byte, digest SigningDigest) (UnsignedTransaction, error) {
	if plan.ValidateStructure() != nil || digest.Validate() != nil || len(encoded) < 2 || len(encoded) > MaxUnsignedTransactionBytes || encoded[0] != byte(EIP1559TransactionType) {
		return UnsignedTransaction{}, core.ErrInvalidArgument
	}
	return UnsignedTransaction{plan: plan, encoded: bytes.Clone(encoded), digest: digest}, nil
}
func (u UnsignedTransaction) Validate() error {
	if u.plan.ValidateStructure() != nil || u.digest.Validate() != nil || len(u.encoded) < 2 || len(u.encoded) > MaxUnsignedTransactionBytes || u.encoded[0] != byte(EIP1559TransactionType) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (u UnsignedTransaction) Plan() TransactionPlan        { return u.plan }
func (u UnsignedTransaction) SigningDigest() SigningDigest { return u.digest }
func (u UnsignedTransaction) Bytes() ([]byte, error) {
	if e := u.Validate(); e != nil {
		return nil, e
	}
	return bytes.Clone(u.encoded), nil
}
func (UnsignedTransaction) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (u *UnsignedTransaction) UnmarshalJSON([]byte) error {
	if u != nil {
		*u = UnsignedTransaction{}
	}
	return core.ErrInvalidMessageEncoding
}
func (u UnsignedTransaction) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "EVMUnsignedTransaction{type:2,bytes:%d}", len(u.encoded))
}
func (u UnsignedTransaction) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("EVMUnsignedTransaction{type:2,bytes:%d}", len(u.encoded)))
}
