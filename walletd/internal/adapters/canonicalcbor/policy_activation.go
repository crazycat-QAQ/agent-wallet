package canonicalcbor

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

// Owner command bodies are a separate fixed schema; existing signed envelopes
// and Manifest encodings stay byte-for-byte unchanged.
type PolicyActivationCodec struct{ modes modes }

var _ protocol.PolicyActivationCodec = (*PolicyActivationCodec)(nil)

func NewPolicyActivationCodec() (*PolicyActivationCodec, error) {
	m, err := newModes()
	if err != nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	return &PolicyActivationCodec{m}, nil
}

type policyActivationBodyDTO struct {
	Version        uint64 `cbor:"1,keyasint"`
	Environment    string `cbor:"2,keyasint"`
	InstanceID     string `cbor:"3,keyasint"`
	WalletID       string `cbor:"4,keyasint"`
	KeyRef         string `cbor:"5,keyasint"`
	OperationID    string `cbor:"6,keyasint"`
	ManifestHash   []byte `cbor:"7,keyasint"`
	PossessionHash []byte `cbor:"8,keyasint"`
}
type policyActivationResolutionDTO struct {
	Version           uint64 `cbor:"1,keyasint"`
	Environment       string `cbor:"2,keyasint"`
	InstanceID        string `cbor:"3,keyasint"`
	WalletID          string `cbor:"4,keyasint"`
	KeyRef            string `cbor:"5,keyasint"`
	OperationID       string `cbor:"6,keyasint"`
	TargetOperationID string `cbor:"7,keyasint"`
	TargetBodyHash    []byte `cbor:"8,keyasint"`
}

func (c *PolicyActivationCodec) encode(v any) ([]byte, error) {
	if c == nil || c.modes.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	b, e := c.modes.enc.Marshal(v)
	if e != nil || c.modes.validate(b) != nil {
		return nil, core.ErrInvalidMessageEncoding
	}
	return b, nil
}
func (c *PolicyActivationCodec) EncodePolicyActivationBody(b policy.ActivationBody) ([]byte, error) {
	if e := b.Validate(); e != nil {
		return nil, e
	}
	return c.encode(policyActivationBodyDTO{1, b.Scope.Environment, string(b.Scope.Wallet.InstanceID), string(b.Scope.Wallet.WalletID), b.Scope.KeyRef, string(b.OperationID), b.ManifestHash[:], b.PossessionHash[:]})
}
func (c *PolicyActivationCodec) HashPolicyActivationBody(b policy.ActivationBody) (identity.MessageDigest, error) {
	v, e := c.EncodePolicyActivationBody(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(policyDigest(policy.DomainActivationBody, v)), nil
}
func (c *PolicyActivationCodec) EncodePolicyActivationResolution(b policy.ActivationResolutionBody) ([]byte, error) {
	if e := b.Validate(); e != nil {
		return nil, e
	}
	return c.encode(policyActivationResolutionDTO{1, b.Scope.Environment, string(b.Scope.Wallet.InstanceID), string(b.Scope.Wallet.WalletID), b.Scope.KeyRef, string(b.OperationID), string(b.TargetOperationID), b.TargetBodyHash[:]})
}
func (c *PolicyActivationCodec) HashPolicyActivationResolution(b policy.ActivationResolutionBody) (identity.MessageDigest, error) {
	v, e := c.EncodePolicyActivationResolution(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(policyDigest(policy.DomainActivationResolution, v)), nil
}
