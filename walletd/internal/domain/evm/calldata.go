package evm

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// MaxCalldataBytes is this profile's v1 input bound, not a network consensus
// limit. Changing the accepted range requires an explicit rules version.
const MaxCalldataBytes = 64 * 1024

// Calldata owns its bytes. An explicit empty value is valid (receive/fallback);
// missing, oversized, odd-length or noncanonical hex input is invalid.
type Calldata struct {
	value []byte
	set   bool
}

func NewCalldata(value []byte) (Calldata, error) {
	if len(value) > MaxCalldataBytes {
		return Calldata{}, domaincore.ErrInvalidArgument
	}
	return Calldata{value: bytes.Clone(value), set: true}, nil
}

func ParseCalldata(s string) (Calldata, error) {
	if len(s) < 2 || len(s) > 2+2*MaxCalldataBytes || s[:2] != "0x" || len(s)%2 != 0 || !lowerHex(s[2:]) {
		return Calldata{}, domaincore.ErrInvalidArgument
	}
	value, err := hex.DecodeString(s[2:])
	if err != nil {
		return Calldata{}, domaincore.ErrInvalidArgument
	}
	return Calldata{value: value, set: true}, nil
}

func (d Calldata) Validate() error {
	if !d.set || len(d.value) > MaxCalldataBytes {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (d Calldata) Bytes() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return bytes.Clone(d.value), nil
}

func (d Calldata) Hex() (string, error) {
	if err := d.Validate(); err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(d.value), nil
}

func (d Calldata) Len() int { return len(d.value) }

// Equal compares owned immutable values, including presence: missing differs
// from explicitly empty calldata. Equality does not replace Validate.
func (d Calldata) Equal(other Calldata) bool {
	return d.set == other.set && bytes.Equal(d.value, other.value)
}

func (d Calldata) MarshalText() ([]byte, error) {
	s, err := d.Hex()
	return []byte(s), err
}

func (d *Calldata) UnmarshalText(raw []byte) error {
	if d == nil {
		return domaincore.ErrInvalidArgument
	}
	*d = Calldata{}
	if len(raw) > 2+2*MaxCalldataBytes {
		return domaincore.ErrInvalidArgument
	}
	value, err := ParseCalldata(string(raw))
	if err != nil {
		return err
	}
	*d = value
	return nil
}

func (d Calldata) MarshalJSON() ([]byte, error) {
	s, err := d.Hex()
	if err != nil {
		return nil, err
	}
	return []byte(`"` + s + `"`), nil
}

func (d *Calldata) UnmarshalJSON(raw []byte) error {
	if d == nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	*d = Calldata{}
	s, ok := canonicalJSONString(raw, 2+2*MaxCalldataBytes)
	if !ok || d.UnmarshalText([]byte(s)) != nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	return nil
}

func (d Calldata) Format(s fmt.State, _ rune) { _, _ = fmt.Fprintf(s, "Calldata{bytes:%d}", d.Len()) }
func (d Calldata) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("Calldata{bytes:%d}", d.Len()))
}
