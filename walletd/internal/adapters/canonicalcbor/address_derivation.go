package canonicalcbor

import (
	"bytes"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type deriveDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Environment string `cbor:"3,keyasint"`
	Instance    string `cbor:"4,keyasint"`
	Wallet      string `cbor:"5,keyasint"`
	Operation   string `cbor:"6,keyasint"`
	Namespace   string `cbor:"7,keyasint"`
	Chain       string `cbor:"8,keyasint"`
	Profile     string `cbor:"9,keyasint"`
	Rules       uint32 `cbor:"10,keyasint"`
}
type AddressDerivationCodec struct{ m modes }

func NewAddressDerivationCodec() (*AddressDerivationCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &AddressDerivationCodec{m}, nil
}
func (c *AddressDerivationCodec) EncodeDerivation(b address.DeriveBody) ([]byte, error) {
	if c == nil || b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(deriveDTO{address.DeriveDomain, 1, b.Environment, string(b.Wallet.InstanceID), string(b.Wallet.WalletID), string(b.OperationID), b.Selection.Chain.Namespace, b.Selection.Chain.Reference, b.Selection.Profile.ID, b.Selection.Profile.RulesVersion})
}
func (c *AddressDerivationCodec) HashDerivation(b address.DeriveBody) (identity.MessageDigest, error) {
	raw, e := c.EncodeDerivation(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(address.DeriveDomain, raw)), nil
}
func (c *AddressDerivationCodec) DecodeDerivation(raw []byte) (address.DeriveBody, error) {
	bad := core.ErrInvalidMessageEncoding
	if c == nil || c.m.validateBounded(raw, 4096) != nil {
		return address.DeriveBody{}, bad
	}
	var d deriveDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != address.DeriveDomain || d.Version != 1 {
		return address.DeriveBody{}, bad
	}
	b := address.DeriveBody{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, Selection: chain.Selection{Chain: chain.Ref{Namespace: d.Namespace, Reference: d.Chain}, Profile: chain.ProfileRef{ID: d.Profile, RulesVersion: d.Rules}}, OperationID: core.OperationID(d.Operation)}
	want, e := c.EncodeDerivation(b)
	if e != nil || !bytes.Equal(want, raw) {
		return address.DeriveBody{}, bad
	}
	return b, nil
}
