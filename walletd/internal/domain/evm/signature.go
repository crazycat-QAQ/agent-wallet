package evm

import (
	"fmt"
	"log/slog"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// TransactionSignature is public mathematical material bound to the full Plan.
// Its constructor checks shape only. The fixed adapter must check semantics,
// digest, low-S, public key and sender; this value is not an authorization grant.
// It contains no SDK objects, mutable slices or signed transaction serialization.
type TransactionSignature struct {
	plan   TransactionPlan
	digest SigningDigest
	public [33]byte
	sig    [65]byte
}

func NewTransactionSignature(p TransactionPlan, d SigningDigest, public [33]byte, sig [65]byte) (TransactionSignature, error) {
	v := TransactionSignature{plan: p, digest: d, public: public, sig: sig}
	if e := v.Validate(); e != nil {
		return TransactionSignature{}, e
	}
	return v, nil
}

func (v TransactionSignature) Validate() error {
	if v.plan.ValidateStructure() != nil || v.digest.Validate() != nil ||
		(v.public[0] != 2 && v.public[0] != 3) || v.sig == [65]byte{} || v.sig[64] > 1 {
		return core.ErrInvalidArgument
	}
	return nil
}
func (v TransactionSignature) Plan() TransactionPlan        { return v.plan }
func (v TransactionSignature) SigningDigest() SigningDigest { return v.digest }
func (v TransactionSignature) PublicKey() [33]byte          { return v.public }
func (v TransactionSignature) Compact() ([65]byte, error) {
	if e := v.Validate(); e != nil {
		return [65]byte{}, e
	}
	return v.sig, nil
}

// Components uses big-endian fixed-width R/S and EIP-1559 yParity (0/1).
// Legacy V=27/28 and EIP-155 chain-encoded V are never accepted or guessed.
func (v TransactionSignature) Components() (r, s [32]byte, yParity byte, err error) {
	if err = v.Validate(); err != nil {
		return r, s, 0, err
	}
	copy(r[:], v.sig[:32])
	copy(s[:], v.sig[32:64])
	return r, s, v.sig[64], nil
}
func (TransactionSignature) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (v *TransactionSignature) UnmarshalJSON([]byte) error {
	if v != nil {
		*v = TransactionSignature{}
	}
	return core.ErrInvalidMessageEncoding
}
func (TransactionSignature) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("EVMTransactionSignature{bytes:65}"))
}
func (TransactionSignature) LogValue() slog.Value {
	return slog.StringValue("EVMTransactionSignature{bytes:65}")
}
