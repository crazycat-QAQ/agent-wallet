package evm

import (
	"encoding/hex"
	"fmt"
	"log/slog"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// TransactionHash identifies complete signed transaction bytes, separately from
// a business PlanHash or SigningDigest. Explicit zero is not missing/private.
type TransactionHash struct {
	value [32]byte
	set   bool
}

func NewTransactionHash(value [32]byte) TransactionHash {
	return TransactionHash{value: value, set: true}
}
func (h TransactionHash) Validate() error {
	if !h.set {
		return core.ErrInvalidArgument
	}
	return nil
}
func (h TransactionHash) Bytes32() ([32]byte, error) { return h.value, h.Validate() }
func (h TransactionHash) Hex() (string, error) {
	if e := h.Validate(); e != nil {
		return "", e
	}
	return "0x" + hex.EncodeToString(h.value[:]), nil
}
func (TransactionHash) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (h *TransactionHash) UnmarshalJSON([]byte) error {
	if h != nil {
		*h = TransactionHash{}
	}
	return core.ErrInvalidMessageEncoding
}
func (TransactionHash) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("EVMTransactionHash{bytes:32}"))
}
func (TransactionHash) LogValue() slog.Value { return slog.StringValue("EVMTransactionHash{bytes:32}") }

// SignedPayload is an owned result contract for later delivery/persistence. The
// constructor checks shape only; the codec must verify actual bytes/hash/Plan.
// It is not an authorization/confirmation/Gate or chain inclusion receipt.
// Default logging/JSON cannot implicitly release the broadcastable transaction;
// a future authorized handler explicitly selects its output fields.
type SignedPayload struct {
	transaction AssembledTransaction
	expected    TransactionHash
}

func NewSignedPayload(transaction AssembledTransaction, expected TransactionHash) (SignedPayload, error) {
	if transaction.Validate() != nil || expected.Validate() != nil {
		return SignedPayload{}, core.ErrInvalidArgument
	}
	return SignedPayload{transaction: transaction, expected: expected}, nil
}
func (p SignedPayload) Validate() error {
	if p.transaction.Validate() != nil || p.expected.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}
func (p SignedPayload) Plan() TransactionPlan             { return p.transaction.Plan() }
func (p SignedPayload) Transaction() AssembledTransaction { return p.transaction }
func (p SignedPayload) ExpectedTxHash() TransactionHash   { return p.expected }
func (p SignedPayload) RawSignedBytes() ([]byte, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	return p.transaction.Bytes()
}
func (p SignedPayload) RawSignedHex() (string, error) {
	b, e := p.RawSignedBytes()
	if e != nil {
		return "", e
	}
	return "0x" + hex.EncodeToString(b), nil
}
func (SignedPayload) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (p *SignedPayload) UnmarshalJSON([]byte) error {
	if p != nil {
		*p = SignedPayload{}
	}
	return core.ErrInvalidMessageEncoding
}
func (SignedPayload) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("EVMSignedPayload{type:2}")) }
func (SignedPayload) LogValue() slog.Value       { return slog.StringValue("EVMSignedPayload{type:2}") }
