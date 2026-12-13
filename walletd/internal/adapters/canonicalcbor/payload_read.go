package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

type payloadReadDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Environment string `cbor:"3,keyasint"`
	Instance    string `cbor:"4,keyasint"`
	Wallet      string `cbor:"5,keyasint"`
	Request     string `cbor:"6,keyasint"`
	Operation   string `cbor:"7,keyasint"`
	Plan        []byte `cbor:"8,keyasint"`
}
type PayloadReadCodec struct{ m modes }

func NewPayloadReadCodec() (*PayloadReadCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &PayloadReadCodec{m}, nil
}
func (c *PayloadReadCodec) EncodePayloadRead(b evm.PayloadReadBody) ([]byte, error) {
	if c == nil || b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(payloadReadDTO{evm.PayloadReadDomain, 1, b.Ref.Environment, string(b.Ref.Wallet.InstanceID), string(b.Ref.Wallet.WalletID), b.Ref.RequestID, string(b.OperationID), b.PlanHash[:]})
}
func (c *PayloadReadCodec) HashPayloadRead(b evm.PayloadReadBody) (identity.MessageDigest, error) {
	raw, e := c.EncodePayloadRead(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(evm.PayloadReadDomain, raw)), nil
}
func (c *PayloadReadCodec) DecodePayloadRead(raw []byte) (evm.PayloadReadBody, error) {
	bad := core.ErrInvalidMessageEncoding
	if c == nil || c.m.validateBounded(raw, 4096) != nil {
		return evm.PayloadReadBody{}, bad
	}
	var d payloadReadDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != evm.PayloadReadDomain || d.Version != 1 || len(d.Plan) != 32 {
		return evm.PayloadReadBody{}, bad
	}
	b := evm.PayloadReadBody{Ref: job.JobRef{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, RequestID: d.Request}, OperationID: core.OperationID(d.Operation)}
	copy(b.PlanHash[:], d.Plan)
	want, e := c.EncodePayloadRead(b)
	if e != nil || !bytes.Equal(want, raw) {
		return evm.PayloadReadBody{}, bad
	}
	return b, nil
}
