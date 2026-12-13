package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"
)

const EVMConfirmationDomain = "agent-wallet/evm-final-plan-confirmation/v1"
const MaxEVMConfirmationBytes = 72 << 10
const confirmationTimeLayout = "2006-01-02T15:04:05.000000000Z"

type evmConfirmationDTO struct {
	Domain      string  `cbor:"1,keyasint"`
	Environment string  `cbor:"2,keyasint"`
	Instance    string  `cbor:"3,keyasint"`
	Wallet      string  `cbor:"4,keyasint"`
	Request     string  `cbor:"5,keyasint"`
	Plan        []byte  `cbor:"6,keyasint"`
	Generation  uint64  `cbor:"7,keyasint"`
	JobVersion  uint64  `cbor:"8,keyasint"`
	ValidUntil  *string `cbor:"9,keyasint"`
}
type EVMConfirmationCodec struct {
	modes modes
	plans *EVMPlanCodec
}

func NewEVMConfirmationCodec() (*EVMConfirmationCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	p, e := NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	return &EVMConfirmationCodec{m, p}, nil
}
func (c *EVMConfirmationCodec) EncodeConfirmation(b evm.ConfirmBody) ([]byte, error) {
	if c == nil || c.modes.enc == nil || c.plans == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	p, e := c.plans.EncodePlan(b.Plan)
	if e != nil {
		return nil, e
	}
	d := evmConfirmationDTO{EVMConfirmationDomain, b.Ref.Environment, string(b.Ref.Wallet.InstanceID), string(b.Ref.Wallet.WalletID), b.Ref.RequestID, p, uint64(b.NonceGeneration), uint64(b.JobVersion), nil}
	if !b.ValidUntil.IsZero() {
		v := b.ValidUntil.UTC().Format(confirmationTimeLayout)
		d.ValidUntil = &v
	}
	return c.modes.enc.Marshal(d)
}
func (c *EVMConfirmationCodec) HashConfirmation(b evm.ConfirmBody) (identity.MessageDigest, error) {
	raw, e := c.EncodeConfirmation(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	h := sha256.New()
	h.Write([]byte(EVMConfirmationDomain + "\x00"))
	h.Write(raw)
	return identity.MessageDigest(h.Sum(nil)), nil
}
func (c *EVMConfirmationCodec) DecodeConfirmation(raw []byte) (evm.ConfirmBody, error) {
	var b evm.ConfirmBody
	bad := func() (evm.ConfirmBody, error) { return evm.ConfirmBody{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.modes.dec == nil || c.plans == nil {
		return b, core.ErrCanonicalCodecUnavailable
	}
	if c.modes.validateBounded(raw, MaxEVMConfirmationBytes) != nil {
		return bad()
	}
	var d evmConfirmationDTO
	if c.modes.dec.Unmarshal(raw, &d) != nil || d.Domain != EVMConfirmationDomain {
		return bad()
	}
	p, e := c.plans.DecodePlan(d.Plan)
	if e != nil {
		return bad()
	}
	b.Plan = p
	b.Ref.Environment = d.Environment
	b.Ref.Wallet = core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}
	b.Ref.RequestID = d.Request
	b.NonceGeneration = core.StateVersion(d.Generation)
	b.JobVersion = core.StateVersion(d.JobVersion)
	if d.ValidUntil != nil {
		b.ValidUntil, e = time.Parse(confirmationTimeLayout, *d.ValidUntil)
		if e != nil || !core.ValidTime(b.ValidUntil) || b.ValidUntil.UTC().Format(confirmationTimeLayout) != *d.ValidUntil {
			return bad()
		}
	}
	canonical, e := c.EncodeConfirmation(b)
	if e != nil || !bytes.Equal(raw, canonical) {
		return bad()
	}
	return b, nil
}
