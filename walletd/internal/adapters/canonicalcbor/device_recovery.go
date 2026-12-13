package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Versioned canonical CBOR. A distinct body domain prevents use as an ordinary
// wallet revoke or as a transaction cancellation.
const freezeDomain = "agent-wallet/recovery/local/freeze/v1"

type freezeWire struct {
	Domain string   `cbor:"1,keyasint"`
	Body   r.Freeze `cbor:"2,keyasint"`
}

func (c *Codec) EncodeFreeze(f r.Freeze) ([]byte, error) {
	if f.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.modes.enc.Marshal(freezeWire{freezeDomain, f})
}
func (c *Codec) DecodeFreeze(raw []byte) (r.Freeze, error) {
	var w freezeWire
	if c.modes.validateBounded(raw, 8192) != nil || c.modes.dec.Unmarshal(raw, &w) != nil {
		return r.Freeze{}, core.ErrInvalidMessageEncoding
	}
	b, e := c.EncodeFreeze(w.Body)
	if e != nil || !bytes.Equal(b, raw) {
		return r.Freeze{}, core.ErrInvalidMessageEncoding
	}
	return w.Body, nil
}
func (c *Codec) HashFreeze(f r.Freeze) (identity.MessageDigest, error) {
	b, e := c.EncodeFreeze(f)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(freezeDomain, b)), nil
}

type legacyTransfer struct {
	Freeze           r.Freeze
	Source           r.MPCIdentity
	Package          string
	Binding          pairing.WalletPeerBinding
	PolicyProtection wallet.BackupProtection
}
type legacyTransferWire struct {
	Domain string         `cbor:"1,keyasint"`
	Body   legacyTransfer `cbor:"2,keyasint"`
}
type transferWire struct {
	Domain string     `cbor:"1,keyasint"`
	Body   r.Transfer `cbor:"2,keyasint"`
}

func (c *Codec) EncodeTransfer(v r.Transfer) ([]byte, error) {
	if v.Validate() != nil {
		return nil, core.ErrScopeMismatch
	}
	if v.Destinations == (core.BackupDestinations{}) && v.SourceProfile == "" {
		return c.modes.enc.Marshal(legacyTransferWire{"agent-wallet/recovery/local/transfer/v1", legacyTransfer{v.Freeze, v.Source, v.Package, v.Binding, v.PolicyProtection}})
	}
	return c.modes.enc.Marshal(transferWire{"agent-wallet/recovery/local/transfer/v2", v})
}
func (c *Codec) DecodeTransfer(raw []byte) (r.Transfer, error) {
	var w transferWire
	if c.modes.validateBounded(raw, 16384) != nil || c.modes.dec.Unmarshal(raw, &w) != nil {
		return r.Transfer{}, core.ErrInvalidMessageEncoding
	}
	b, e := c.EncodeTransfer(w.Body)
	if e != nil || !bytes.Equal(b, raw) {
		return r.Transfer{}, core.ErrInvalidMessageEncoding
	}
	return w.Body, nil
}
