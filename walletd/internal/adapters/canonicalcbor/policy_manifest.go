package canonicalcbor

import (
	"bytes"
	"crypto/sha256"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

const MaxPolicyEncodedBytes = 256 << 10

type PolicyManifestCodec struct{ modes modes }

var _ protocolports.PolicyManifestCodec = (*PolicyManifestCodec)(nil)

func NewPolicyManifestCodec() (*PolicyManifestCodec, error) {
	m, err := newModes()
	if err != nil {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	return &PolicyManifestCodec{modes: m}, nil
}

func (c *PolicyManifestCodec) ready() bool {
	return c != nil && c.modes.enc != nil && c.modes.dec != nil
}

func (c *PolicyManifestCodec) encode(value any) ([]byte, error) {
	// Private helper receives only the fixed DTOs below, never arbitrary input.
	encoded, err := c.modes.enc.Marshal(value)
	if err != nil || c.modes.validateBounded(encoded, MaxPolicyEncodedBytes) != nil {
		return nil, domaincore.ErrInvalidMessageEncoding
	}
	return encoded, nil
}

func policyDigest(domain string, encoded []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domain)) // Identity v1 framing: no extra separator.
	_, _ = h.Write(encoded)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (c *PolicyManifestCodec) HashRules(rules policymodel.Rules) (policymodel.RulesHash, error) {
	if !c.ready() {
		return policymodel.RulesHash{}, domaincore.ErrCanonicalCodecUnavailable
	}
	if err := rules.Validate(); err != nil {
		return policymodel.RulesHash{}, err
	}
	encoded, err := c.encode(policyRulesWire(rules))
	if err != nil {
		return policymodel.RulesHash{}, err
	}
	return policymodel.RulesHash(policyDigest(policymodel.DomainRules, encoded)), nil
}

func (c *PolicyManifestCodec) wire(manifest policymodel.Manifest) (policyManifestDTO, error) {
	if err := manifest.Validate(); err != nil {
		return policyManifestDTO{}, err
	}
	f := manifest.Fields()
	rulesHash, err := c.HashRules(f.Rules)
	if err != nil {
		return policyManifestDTO{}, err
	}
	return policyManifestDTO{
		Domain: string(identitymodel.DomainPolicyManifest), Version: f.Version,
		Environment: f.Scope.Environment, InstanceID: string(f.Scope.Wallet.InstanceID), WalletID: string(f.Scope.Wallet.WalletID), KeyRef: f.Scope.KeyRef,
		PolicyVersion: uint64(f.PolicyVersion), PreviousHash: f.PreviousPolicyHash[:], Algorithm: string(identitymodel.AlgorithmEd25519),
		OwnerVersion: uint64(f.OwnerCredentialVersion), OwnerKeyID: f.OwnerKeyID[:],
		Agent:     policyAgentDTO{ID: f.Agent.AgentID, PublicKey: f.Agent.Key.PublicKey[:], KeyID: f.Agent.Key.KeyID[:], CredentialVersion: uint64(f.Agent.CredentialVersion), BindingVersion: uint64(f.Agent.BindingVersion), Status: string(f.Agent.Status), Scopes: f.Agent.Scopes},
		NotBefore: uint64(f.NotBefore), ExpiresAt: uint64(f.ExpiresAt), RulesHash: rulesHash[:], Rules: policyRulesWire(f.Rules),
	}, nil
}

func (c *PolicyManifestCodec) EncodeManifest(manifest policymodel.Manifest) ([]byte, error) {
	if !c.ready() {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	dto, err := c.wire(manifest)
	if err != nil {
		return nil, err
	}
	return c.encode(dto)
}

func (c *PolicyManifestCodec) HashManifest(manifest policymodel.Manifest) (policymodel.ManifestHash, error) {
	encoded, err := c.EncodeManifest(manifest)
	if err != nil {
		return policymodel.ManifestHash{}, err
	}
	return policymodel.ManifestHash(policyDigest(string(identitymodel.DomainPolicyManifest), encoded)), nil
}

func (c *PolicyManifestCodec) DecodeManifest(encoded []byte) (policymodel.Manifest, error) {
	if !c.ready() {
		return policymodel.Manifest{}, domaincore.ErrCanonicalCodecUnavailable
	}
	bad := func() (policymodel.Manifest, error) {
		return policymodel.Manifest{}, domaincore.ErrInvalidMessageEncoding
	}
	if c.modes.validateBounded(encoded, MaxPolicyEncodedBytes) != nil {
		return bad()
	}
	var dto policyManifestDTO
	if c.modes.dec.Unmarshal(encoded, &dto) != nil {
		return bad()
	}
	value, err := dto.value()
	if err != nil {
		return bad()
	}
	canonical, err := c.EncodeManifest(value)
	// This also checks RulesHash and all required zero/false/empty fields.
	if err != nil || !bytes.Equal(encoded, canonical) {
		return bad()
	}
	return value, nil
}

type signedPolicyDTO struct {
	Manifest  policyManifestDTO `cbor:"1,keyasint"`
	Hash      []byte            `cbor:"2,keyasint"`
	Signature []byte            `cbor:"3,keyasint"`
}

func (c *PolicyManifestCodec) EncodeSignedManifest(signed policymodel.SignedManifest) ([]byte, error) {
	if !c.ready() {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	if err := signed.Validate(); err != nil {
		return nil, err
	}
	dto, err := c.wire(signed.Manifest)
	if err != nil {
		return nil, err
	}
	hash, err := c.HashManifest(signed.Manifest)
	if err != nil {
		return nil, err
	}
	return c.encode(signedPolicyDTO{Manifest: dto, Hash: hash[:], Signature: signed.Signature[:]})
}

func (c *PolicyManifestCodec) DecodeSignedManifest(encoded []byte) (policymodel.SignedManifest, error) {
	if !c.ready() {
		return policymodel.SignedManifest{}, domaincore.ErrCanonicalCodecUnavailable
	}
	bad := func() (policymodel.SignedManifest, error) {
		return policymodel.SignedManifest{}, domaincore.ErrInvalidMessageEncoding
	}
	if c.modes.validateBounded(encoded, MaxPolicyEncodedBytes) != nil {
		return bad()
	}
	var dto signedPolicyDTO
	if c.modes.dec.Unmarshal(encoded, &dto) != nil || len(dto.Hash) != 32 || len(dto.Signature) != 64 {
		return bad()
	}
	manifest, err := dto.Manifest.value()
	if err != nil {
		return bad()
	}
	value := policymodel.SignedManifest{Manifest: manifest, Signature: identitymodel.MessageSignature(dto.Signature)}
	canonical, err := c.EncodeSignedManifest(value)
	if err != nil || !bytes.Equal(encoded, canonical) {
		return bad()
	}
	return value, nil
}
