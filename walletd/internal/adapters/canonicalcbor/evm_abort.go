package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const EVMAbortDomain = "agent-wallet/evm-transaction-abort/v1"

type evmAbortDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Environment string `cbor:"2,keyasint"`
	Instance    string `cbor:"3,keyasint"`
	Wallet      string `cbor:"4,keyasint"`
	Request     string `cbor:"5,keyasint"`
	Plan        []byte `cbor:"6,keyasint"`
	Generation  uint64 `cbor:"7,keyasint"`
	JobVersion  uint64 `cbor:"8,keyasint"`
	Reason      string `cbor:"9,keyasint"`
}
type EVMAbortCodec struct{ modes modes }

func NewEVMAbortCodec() (*EVMAbortCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &EVMAbortCodec{m}, nil
}
func (c *EVMAbortCodec) EncodeAbort(b evm.AbortBody) ([]byte, error) {
	if c == nil || c.modes.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.modes.enc.Marshal(evmAbortDTO{EVMAbortDomain, b.Ref.Environment, string(b.Ref.Wallet.InstanceID), string(b.Ref.Wallet.WalletID), b.Ref.RequestID, b.PlanHash[:], uint64(b.Generation), uint64(b.JobVersion), string(b.Reason)})
}
func (c *EVMAbortCodec) HashAbort(b evm.AbortBody) (identity.MessageDigest, error) {
	raw, e := c.EncodeAbort(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	h := sha256.New()
	h.Write([]byte(EVMAbortDomain + "\x00"))
	h.Write(raw)
	return identity.MessageDigest(h.Sum(nil)), nil
}
func (c *EVMAbortCodec) DecodeAbort(raw []byte) (evm.AbortBody, error) {
	var b evm.AbortBody
	bad := func() (evm.AbortBody, error) { return evm.AbortBody{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.modes.dec == nil {
		return b, core.ErrCanonicalCodecUnavailable
	}
	if c.modes.validateBounded(raw, 2048) != nil {
		return bad()
	}
	var d evmAbortDTO
	if c.modes.dec.Unmarshal(raw, &d) != nil || d.Domain != EVMAbortDomain || len(d.Plan) != 32 {
		return bad()
	}
	b.Ref.Environment = d.Environment
	b.Ref.Wallet = core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}
	b.Ref.RequestID = d.Request
	copy(b.PlanHash[:], d.Plan)
	b.Generation = core.StateVersion(d.Generation)
	b.JobVersion = core.StateVersion(d.JobVersion)
	b.Reason = evm.AbortReason(d.Reason)
	canonical, e := c.EncodeAbort(b)
	if e != nil || !bytes.Equal(raw, canonical) {
		return bad()
	}
	return b, nil
}
