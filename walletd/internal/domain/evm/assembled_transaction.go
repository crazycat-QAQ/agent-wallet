package evm

import (
	"bytes"
	"fmt"
	"log/slog"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Project allocation bound, not a network consensus size limit. It includes
// the existing 64 KiB calldata limit plus Type-2 fields and full R/S/yParity.
const MaxAssembledTransactionBytes = MaxCalldataBytes + 512

// AssembledTransaction owns internal signed encoding and the complete public
// signature/Plan snapshot. Shape validation is not transaction verification or
// proof of authorization. Bytes is for trusted internal verification, not an
// external Raw Tx input/output contract or an Expected TxHash declaration.
type AssembledTransaction struct {
	signature TransactionSignature
	encoded   []byte
}

func NewAssembledTransaction(signature TransactionSignature, encoded []byte) (AssembledTransaction, error) {
	if signature.Validate() != nil || !validAssembledEncodingShape(encoded) {
		return AssembledTransaction{}, core.ErrInvalidArgument
	}
	return AssembledTransaction{signature: signature, encoded: bytes.Clone(encoded)}, nil
}
func validAssembledEncodingShape(encoded []byte) bool {
	return len(encoded) >= 2 && len(encoded) <= MaxAssembledTransactionBytes && encoded[0] == byte(EIP1559TransactionType)
}
func (v AssembledTransaction) Validate() error {
	if v.signature.Validate() != nil || !validAssembledEncodingShape(v.encoded) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (v AssembledTransaction) Plan() TransactionPlan           { return v.signature.Plan() }
func (v AssembledTransaction) Signature() TransactionSignature { return v.signature }
func (v AssembledTransaction) Bytes() ([]byte, error) {
	if e := v.Validate(); e != nil {
		return nil, e
	}
	return bytes.Clone(v.encoded), nil
}
func (AssembledTransaction) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (v *AssembledTransaction) UnmarshalJSON([]byte) error {
	if v != nil {
		*v = AssembledTransaction{}
	}
	return core.ErrInvalidMessageEncoding
}
func (v AssembledTransaction) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "EVMAssembledTransaction{type:2,bytes:%d}", len(v.encoded))
}
func (v AssembledTransaction) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("EVMAssembledTransaction{type:2,bytes:%d}", len(v.encoded)))
}
