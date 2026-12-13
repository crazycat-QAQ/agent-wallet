package evm

import (
	"math/big"
	"strconv"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const MaxUint256DecimalBytes = 78

// Uint256 owns its value. The zero Go value means missing, not explicit zero.
// No mutable big.Int crosses the domain boundary.
type Uint256 struct {
	value [32]byte
	set   bool
}

func ParseUint256(s string) (Uint256, error) {
	if !canonicalDecimal(s, MaxUint256DecimalBytes) {
		return Uint256{}, domaincore.ErrInvalidArgument
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.BitLen() > 256 {
		return Uint256{}, domaincore.ErrInvalidArgument
	}
	var value [32]byte
	n.FillBytes(value[:])
	return Uint256FromBytes(value), nil
}

func Uint256FromBytes(value [32]byte) Uint256 { return Uint256{value: value, set: true} }

func (n Uint256) Validate() error {
	if !n.set {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (n Uint256) Bytes32() ([32]byte, error) {
	if err := n.Validate(); err != nil {
		return [32]byte{}, err
	}
	return n.value, nil
}

func (n Uint256) Decimal() (string, error) {
	if err := n.Validate(); err != nil {
		return "", err
	}
	return new(big.Int).SetBytes(n.value[:]).String(), nil
}

func (n Uint256) IsZero() bool { return n.set && n.value == [32]byte{} }

func (n Uint256) MarshalText() ([]byte, error) {
	s, err := n.Decimal()
	return []byte(s), err
}

func (n *Uint256) UnmarshalText(text []byte) error {
	if n == nil {
		return domaincore.ErrInvalidArgument
	}
	*n = Uint256{}
	if len(text) > MaxUint256DecimalBytes {
		return domaincore.ErrInvalidArgument
	}
	value, err := ParseUint256(string(text))
	if err != nil {
		return err
	}
	*n = value
	return nil
}

func (n Uint256) MarshalJSON() ([]byte, error) {
	s, err := n.Decimal()
	if err != nil {
		return nil, err
	}
	return []byte(`"` + s + `"`), nil
}

func (n *Uint256) UnmarshalJSON(raw []byte) error {
	if n == nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	*n = Uint256{}
	s, ok := canonicalJSONString(raw, MaxUint256DecimalBytes)
	if !ok || n.UnmarshalText([]byte(s)) != nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	return nil
}

func canonicalDecimal(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Scalars accept only their canonical JSON string spelling, without escapes,
// whitespace or numeric aliases. The containing API decoder is defined later.
func canonicalJSONString(raw []byte, maxBytes int) (string, bool) {
	if len(raw) < 2 || len(raw) > maxBytes+2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	return string(raw[1 : len(raw)-1]), true
}

// GasLimit is a positive uint64, encoded as a decimal string, never a float.
type GasLimit struct {
	value uint64
	set   bool
}

func NewGasLimit(value uint64) (GasLimit, error) {
	if value == 0 {
		return GasLimit{}, domaincore.ErrInvalidArgument
	}
	return GasLimit{value: value, set: true}, nil
}

func ParseGasLimit(s string) (GasLimit, error) {
	if !canonicalDecimal(s, 20) {
		return GasLimit{}, domaincore.ErrInvalidArgument
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return GasLimit{}, domaincore.ErrInvalidArgument
	}
	return NewGasLimit(n)
}

func (n GasLimit) Validate() error {
	if !n.set || n.value == 0 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (n GasLimit) Uint64() (uint64, error) { return n.value, n.Validate() }

func (n GasLimit) MarshalText() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return []byte(strconv.FormatUint(n.value, 10)), nil
}

func (n *GasLimit) UnmarshalText(raw []byte) error {
	if n == nil {
		return domaincore.ErrInvalidArgument
	}
	*n = GasLimit{}
	if len(raw) > 20 {
		return domaincore.ErrInvalidArgument
	}
	value, err := ParseGasLimit(string(raw))
	if err != nil {
		return err
	}
	*n = value
	return nil
}

func (n GasLimit) MarshalJSON() ([]byte, error) {
	text, err := n.MarshalText()
	if err != nil {
		return nil, err
	}
	return []byte(`"` + string(text) + `"`), nil
}

func (n *GasLimit) UnmarshalJSON(raw []byte) error {
	if n == nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	*n = GasLimit{}
	s, ok := canonicalJSONString(raw, 20)
	if !ok || n.UnmarshalText([]byte(s)) != nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	return nil
}
