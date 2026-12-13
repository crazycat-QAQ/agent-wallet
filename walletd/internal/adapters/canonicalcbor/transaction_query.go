package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type queryDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Action      string `cbor:"3,keyasint"`
	Environment string `cbor:"4,keyasint"`
	Instance    string `cbor:"5,keyasint"`
	Wallet      string `cbor:"6,keyasint"`
	Request     string `cbor:"7,keyasint"`
	Operation   string `cbor:"8,keyasint"`
	After       uint64 `cbor:"9,keyasint"`
	AfterID     string `cbor:"10,keyasint"`
	Limit       uint32 `cbor:"11,keyasint"`
	Timeout     uint64 `cbor:"12,keyasint"`
	GrantID     string `cbor:"13,keyasint,omitempty"`
	GrantHash   []byte `cbor:"14,keyasint,omitempty"`
}
type QueryCodec struct{ m modes }

func NewQueryCodec() (*QueryCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &QueryCodec{m}, nil
}
func (c *QueryCodec) EncodeQuery(b evm.QueryBody) ([]byte, error) {
	if c == nil || b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	var hash []byte
	if b.GrantID != "" {
		hash = b.GrantHash[:]
	}
	return c.m.enc.Marshal(queryDTO{evm.QueryDomain, 1, string(b.Action), b.Environment, string(b.Wallet.InstanceID), string(b.Wallet.WalletID), b.RequestID, string(b.OperationID), b.After, b.AfterID, b.Limit, b.TimeoutSeconds, b.GrantID, hash})
}
func (c *QueryCodec) HashQuery(b evm.QueryBody) (identity.MessageDigest, error) {
	raw, e := c.EncodeQuery(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(evm.QueryDomain, raw)), nil
}
func (c *QueryCodec) DecodeQuery(raw []byte) (evm.QueryBody, error) {
	bad := core.ErrInvalidMessageEncoding
	if c == nil || c.m.validateBounded(raw, 4096) != nil {
		return evm.QueryBody{}, bad
	}
	var d queryDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != evm.QueryDomain || d.Version != 1 {
		return evm.QueryBody{}, bad
	}
	b := evm.QueryBody{Action: identity.APIAction(d.Action), Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, RequestID: d.Request, OperationID: core.OperationID(d.Operation), After: d.After, AfterID: d.AfterID, Limit: d.Limit, TimeoutSeconds: d.Timeout}
	b.GrantID = d.GrantID
	if len(d.GrantHash) != 0 && len(d.GrantHash) != 32 {
		return evm.QueryBody{}, bad
	}
	copy(b.GrantHash[:], d.GrantHash)
	want, e := c.EncodeQuery(b)
	if e != nil || !bytes.Equal(want, raw) {
		return evm.QueryBody{}, bad
	}
	return b, nil
}
