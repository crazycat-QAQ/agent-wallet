package canonicalcbor

import (
	"bytes"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const QuotaMaxBytes = 8192

// Mandatory numeric keys and explicit null token/trust branches. No free payload.
type quotaUsageDTO struct {
	FeeContract    evm.FeeContract   `cbor:"8,keyasint,omitempty"`
	Operation      string            `cbor:"1,keyasint"`
	Accounting     string            `cbor:"2,keyasint"`
	NativeMetadata policyMetadataDTO `cbor:"3,keyasint"`
	Native         []byte            `cbor:"4,keyasint"`
	Gas            []byte            `cbor:"5,keyasint"`
	Token          *quotaTokenDTO    `cbor:"6,keyasint"`
	Trusted        *policyTrustedDTO `cbor:"7,keyasint"`
}
type quotaTokenDTO struct {
	Contract []byte            `cbor:"1,keyasint"`
	Metadata policyMetadataDTO `cbor:"2,keyasint"`
	Amount   []byte            `cbor:"3,keyasint"`
}
type quotaEntryDTO struct {
	Environment   string            `cbor:"1,keyasint"`
	Request       string            `cbor:"2,keyasint"`
	ID            string            `cbor:"3,keyasint"`
	Binding       evmPlanBindingDTO `cbor:"4,keyasint"`
	PlanVersion   uint64            `cbor:"5,keyasint"`
	PlanHash      []byte            `cbor:"6,keyasint"`
	PolicyVersion uint64            `cbor:"7,keyasint"`
	PolicyHash    []byte            `cbor:"8,keyasint"`
	ProofHash     []byte            `cbor:"9,keyasint"`
	Usage         quotaUsageDTO     `cbor:"10,keyasint"`
	From          []byte            `cbor:"11,keyasint"`
	Nonce         uint64            `cbor:"12,keyasint"`
	Generation    uint64            `cbor:"13,keyasint"`
	Created       string            `cbor:"14,keyasint"`
	Until         string            `cbor:"15,keyasint"`
}
type quotaAuthorityDTO struct {
	Instance    string `cbor:"1,keyasint"`
	Environment string `cbor:"2,keyasint"`
	Actor       string `cbor:"3,keyasint"`
	Device      string `cbor:"4,keyasint"`
	KeyID       []byte `cbor:"5,keyasint"`
	Version     uint64 `cbor:"6,keyasint"`
}

func quotaAuthorityWire(a quota.Authority) quotaAuthorityDTO {
	return quotaAuthorityDTO{string(a.InstanceID), a.Environment, string(a.Actor), a.DeviceID, a.KeyID[:], uint64(a.Version)}
}
func (d quotaAuthorityDTO) value() (quota.Authority, error) {
	a := quota.Authority{InstanceID: core.InstanceID(d.Instance), Environment: d.Environment, Actor: core.NodeRole(d.Actor), DeviceID: d.Device, Version: core.StateVersion(d.Version)}
	if len(d.KeyID) != 32 {
		return a, core.ErrInvalidMessageEncoding
	}
	copy(a.KeyID[:], d.KeyID)
	return a, a.Validate()
}
func quotaUsageWire(u evm.PolicyUsage) quotaUsageDTO {
	n, _ := u.NativeValue.Bytes32()
	g, _ := u.MaximumGasCost.Bytes32()
	d := quotaUsageDTO{FeeContract: u.FeeContract, Operation: string(u.Operation), Accounting: string(u.Accounting), NativeMetadata: policyMetadataWire(u.NativeMetadata), Native: n[:], Gas: g[:]}
	if u.Token != nil {
		a, _ := u.Token.Contract.Bytes20()
		v, _ := u.Token.Amount.Bytes32()
		d.Token = &quotaTokenDTO{a[:], policyMetadataWire(u.Token.Metadata), v[:]}
	}
	if u.Trusted != nil {
		a, _ := u.Trusted.Contract.Bytes20()
		d.Trusted = &policyTrustedDTO{a[:], u.Trusted.Methods, string(u.Trusted.Accounting)}
	}
	return d
}
func (d quotaUsageDTO) value() (u evm.PolicyUsage, err error) {
	bad := func() (evm.PolicyUsage, error) { return evm.PolicyUsage{}, core.ErrInvalidMessageEncoding }
	if d.NativeMetadata.Decimals > 255 {
		return bad()
	}
	u.Operation = evm.OperationKind(d.Operation)
	u.Accounting = evm.AccountingMode(d.Accounting)
	u.FeeContract = d.FeeContract
	u.NativeMetadata = evm.PolicyAssetMetadata{Decimals: uint8(d.NativeMetadata.Decimals), Version: core.StateVersion(d.NativeMetadata.Version)}
	u.NativeValue, err = planUint256(d.Native)
	if err != nil {
		return bad()
	}
	u.MaximumGasCost, err = planUint256(d.Gas)
	if err != nil {
		return bad()
	}
	if d.Token != nil {
		if d.Token.Metadata.Decimals > 255 {
			return bad()
		}
		a, e := planAddress(d.Token.Contract)
		if e != nil {
			return bad()
		}
		v, e := planUint256(d.Token.Amount)
		if e != nil {
			return bad()
		}
		u.Token = &evm.PolicyTokenUsage{Contract: a, Amount: v, Metadata: evm.PolicyAssetMetadata{Decimals: uint8(d.Token.Metadata.Decimals), Version: core.StateVersion(d.Token.Metadata.Version)}}
	}
	if d.Trusted != nil {
		a, e := planAddress(d.Trusted.Contract)
		if e != nil {
			return bad()
		}
		u.Trusted = &evm.TrustedContractPolicy{Contract: a, Methods: d.Trusted.Methods, Accounting: evm.AccountingMode(d.Trusted.Accounting)}
	}
	if u.Validate() != nil {
		return bad()
	}
	return u, nil
}
func quotaEntryWire(e quota.Entry) quotaEntryDTO {
	b := e.Plan.Binding
	a, _ := e.Slot.Account.Address.Bytes20()
	return quotaEntryDTO{Environment: e.Ref.Environment, Request: e.Ref.RequestID, ID: e.ID, Binding: evmPlanBindingDTO{Namespace: b.Selection.Chain.Namespace, ChainID: b.Selection.Chain.Reference, ProfileID: b.Selection.Profile.ID, RulesVersion: uint64(b.Selection.Profile.RulesVersion), InstanceID: string(b.Wallet.InstanceID), WalletID: string(b.Wallet.WalletID), AddressID: b.AddressID, KeyRef: b.KeyRef, BackendID: b.BackendID, DerivationScheme: b.DerivationScheme, DerivationPath: b.DerivationPath, RootIdentityHash: b.RootIdentityHash[:]}, PlanVersion: uint64(e.Plan.SchemaVersion), PlanHash: e.Plan.Hash[:], PolicyVersion: uint64(e.PolicyVersion), PolicyHash: e.PolicyHash[:], ProofHash: e.ProofHash[:], Usage: quotaUsageWire(e.EVM), From: a[:], Nonce: e.Slot.Nonce, Generation: uint64(e.Slot.Generation), Created: e.CreatedAt.UTC().Format(auditTime), Until: e.ValidUntil.UTC().Format(auditTime)}
}
func (d quotaEntryDTO) value() (quota.Entry, error) { return d.withSource("", nil) }
func (d quotaEntryDTO) withSource(source string, grant *[32]byte) (out quota.Entry, err error) {
	bad := func() (quota.Entry, error) { return quota.Entry{}, core.ErrInvalidMessageEncoding }
	b := d.Binding
	if b.RulesVersion > uint64(^uint32(0)) || d.PlanVersion > uint64(^uint32(0)) || len(b.RootIdentityHash) != 32 || len(d.PlanHash) != 32 || len(d.PolicyHash) != 32 || len(d.ProofHash) != 32 {
		return bad()
	}
	binding := chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: b.Namespace, Reference: b.ChainID}, Profile: chain.ProfileRef{ID: b.ProfileID, RulesVersion: uint32(b.RulesVersion)}}, Wallet: core.WalletRef{InstanceID: core.InstanceID(b.InstanceID), WalletID: core.WalletID(b.WalletID)}, AddressID: b.AddressID, KeyRef: b.KeyRef, BackendID: b.BackendID, DerivationScheme: b.DerivationScheme, DerivationPath: b.DerivationPath}
	copy(binding.RootIdentityHash[:], b.RootIdentityHash)
	out = quota.Entry{Source: source, GrantHash: grant, Ref: job.JobRef{Environment: d.Environment, Wallet: binding.Wallet, RequestID: d.Request}, ID: d.ID, Plan: job.PlanCommitment{Binding: binding, SchemaVersion: uint32(d.PlanVersion)}, PolicyVersion: core.StateVersion(d.PolicyVersion), State: quota.Reserved, Version: 1}
	copy(out.Plan.Hash[:], d.PlanHash)
	copy(out.PolicyHash[:], d.PolicyHash)
	copy(out.ProofHash[:], d.ProofHash)
	out.EVM, err = d.Usage.value()
	if err != nil {
		return bad()
	}
	a, e := planAddress(d.From)
	if e != nil {
		return bad()
	}
	out.Slot = quota.Slot{Account: evm.NonceAccount{InstanceID: binding.Wallet.InstanceID, Environment: d.Environment, Chain: binding.Selection.Chain, Address: a}, Nonce: d.Nonce, Generation: core.StateVersion(d.Generation)}
	out.CreatedAt, err = time.Parse(auditTime, d.Created)
	if err != nil {
		return bad()
	}
	out.UpdatedAt = out.CreatedAt
	out.ValidUntil, err = time.Parse(auditTime, d.Until)
	if err != nil || out.Validate() != nil {
		return bad()
	}
	return out, nil
}

type authorizationDTO struct {
	Domain            string            `cbor:"1,keyasint"`
	Version           uint64            `cbor:"2,keyasint"`
	Kind              string            `cbor:"3,keyasint"`
	Entry             quotaEntryDTO     `cbor:"4,keyasint"`
	IntentProof       []byte            `cbor:"5,keyasint"`
	RulesHash         []byte            `cbor:"6,keyasint"`
	AgentID           string            `cbor:"7,keyasint"`
	CredentialVersion uint64            `cbor:"8,keyasint"`
	BindingVersion    uint64            `cbor:"9,keyasint"`
	AgentKeyID        []byte            `cbor:"10,keyasint"`
	JobVersion        uint64            `cbor:"11,keyasint"`
	AgentVersion      uint64            `cbor:"12,keyasint"`
	WalletVersion     uint64            `cbor:"13,keyasint"`
	Sequence          uint64            `cbor:"14,keyasint"`
	Authority         quotaAuthorityDTO `cbor:"15,keyasint"`
}
type AuthorizationCodec struct{ m modes }

func NewAuthorizationCodec() (*AuthorizationCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &AuthorizationCodec{m}, nil
}
func (c *AuthorizationCodec) EncodeAuthorization(r quota.AuthorizationReceipt) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(authorizationDTO{quota.AuthorizationDomain, r.Version, r.Kind, quotaEntryWire(r.Reservation), r.IntentProofHash[:], r.RulesHash[:], r.Agent.Credential.AgentID, uint64(r.Agent.Credential.CredentialVersion), uint64(r.Agent.BindingVersion), r.Agent.KeyID[:], uint64(r.JobVersion), uint64(r.AgentRecordVersion), uint64(r.WalletVersion), uint64(r.Sequence), quotaAuthorityWire(r.Authority)})
}
func (c *AuthorizationCodec) HashAuthorization(r quota.AuthorizationReceipt) (quota.Hash, error) {
	b, e := c.EncodeAuthorization(r)
	if e != nil {
		return quota.Hash{}, e
	}
	return quota.Hash(auditDigest(quota.AuthorizationDomain, b)), nil
}
func (c *AuthorizationCodec) DecodeAuthorization(raw []byte) (out quota.AuthorizationReceipt, err error) {
	bad := func() (quota.AuthorizationReceipt, error) {
		return quota.AuthorizationReceipt{}, core.ErrInvalidMessageEncoding
	}
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, QuotaMaxBytes) != nil {
		return bad()
	}
	var d authorizationDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != quota.AuthorizationDomain || len(d.IntentProof) != 32 || len(d.RulesHash) != 32 || len(d.AgentKeyID) != 32 {
		return bad()
	}
	out.Version = d.Version
	out.Kind = d.Kind
	out.Reservation, err = d.Entry.value()
	if err != nil {
		return bad()
	}
	copy(out.IntentProofHash[:], d.IntentProof)
	copy(out.RulesHash[:], d.RulesHash)
	out.Agent = job.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: out.Reservation.Ref.Wallet, AgentID: d.AgentID, CredentialVersion: identity.CredentialVersion(d.CredentialVersion)}, BindingVersion: core.StateVersion(d.BindingVersion)}
	copy(out.Agent.KeyID[:], d.AgentKeyID)
	out.JobVersion = core.StateVersion(d.JobVersion)
	out.AgentRecordVersion = core.StateVersion(d.AgentVersion)
	out.WalletVersion = core.StateVersion(d.WalletVersion)
	out.Sequence = core.StateVersion(d.Sequence)
	out.Authority, err = d.Authority.value()
	if err != nil {
		return bad()
	}
	out.CreatedAt = out.Reservation.CreatedAt
	b, e := c.EncodeAuthorization(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *AuthorizationCodec) EncodeSignedAuthorization(r quota.SignedAuthorization) ([]byte, error) {
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	b, e := c.EncodeAuthorization(r.Receipt)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(signedAuditDTO{b, r.Signature[:]})
}
func (c *AuthorizationCodec) DecodeSignedAuthorization(raw []byte) (out quota.SignedAuthorization, err error) {
	bad := func() (quota.SignedAuthorization, error) {
		return quota.SignedAuthorization{}, core.ErrInvalidMessageEncoding
	}
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, QuotaMaxBytes) != nil {
		return bad()
	}
	var d signedAuditDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || len(d.Signature) != 64 {
		return bad()
	}
	out.Receipt, err = c.DecodeAuthorization(d.Body)
	if err != nil {
		return bad()
	}
	copy(out.Signature[:], d.Signature)
	b, e := c.EncodeSignedAuthorization(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *AuthorizationCodec) HashSignedAuthorization(r quota.SignedAuthorization) (quota.Hash, error) {
	b, e := c.EncodeSignedAuthorization(r)
	if e != nil {
		return quota.Hash{}, e
	}
	return quota.Hash(auditDigest(quota.SignedAuthorizationDomain, b)), nil
}
