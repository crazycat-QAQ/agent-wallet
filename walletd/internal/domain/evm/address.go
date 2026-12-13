package evm

import (
	"encoding/hex"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Address is an initialized 20-byte value. Explicit zero is distinct from
// missing; permission, account/code existence and burn policy are later checks.
type Address struct {
	value [20]byte
	set   bool
}

func NewAddress(value [20]byte) Address { return Address{value: value, set: true} }

// ParseCanonicalAddress accepts normalized lowercase only. Human mixed-case
// input must go through the adapter's checksum-aware ParseAddress first.
func ParseCanonicalAddress(s string) (Address, error) {
	if len(s) != 42 || s[:2] != "0x" || !lowerHex(s[2:]) {
		return Address{}, domaincore.ErrInvalidArgument
	}
	var value [20]byte
	if _, err := hex.Decode(value[:], []byte(s[2:])); err != nil {
		return Address{}, domaincore.ErrInvalidArgument
	}
	return NewAddress(value), nil
}

func (a Address) Validate() error {
	if !a.set {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (a Address) Bytes20() ([20]byte, error) { return a.value, a.Validate() }

func (a Address) Hex() (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(a.value[:]), nil
}

func (a Address) MarshalText() ([]byte, error) {
	s, err := a.Hex()
	return []byte(s), err
}

func (a *Address) UnmarshalText(raw []byte) error {
	if a == nil {
		return domaincore.ErrInvalidArgument
	}
	*a = Address{}
	if len(raw) != 42 {
		return domaincore.ErrInvalidArgument
	}
	value, err := ParseCanonicalAddress(string(raw))
	if err != nil {
		return err
	}
	*a = value
	return nil
}

func (a Address) MarshalJSON() ([]byte, error) {
	s, err := a.Hex()
	if err != nil {
		return nil, err
	}
	return []byte(`"` + s + `"`), nil
}

func (a *Address) UnmarshalJSON(raw []byte) error {
	if a == nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	*a = Address{}
	s, ok := canonicalJSONString(raw, 42)
	if !ok || a.UnmarshalText([]byte(s)) != nil {
		return domaincore.ErrInvalidMessageEncoding
	}
	return nil
}

func lowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
