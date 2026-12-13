// Package policy defines untrusted signed policy values and pure validation.
// No value here authenticates a caller, activates policy or grants signing.
package policy

import (
	"slices"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const ManifestVersion = uint64(1)
const RulesVersion = uint64(1)
const MaxPolicyChains = 8
const DomainRules = "agent-wallet/policy-rules/v1"

type ManifestHash [32]byte
type RulesHash [32]byte
type Window string

const Rolling24Hours Window = "rolling_24h"
const UTCDay Window = "utc_day"

type RateLimit struct {
	WindowSeconds uint64
	MaxRequests   uint64
}

// Rules has a closed, typed v1 EVM branch. Adding another chain family requires
// an explicit versioned schema, not an opaque extension or EVM-shaped fields.
type Rules struct {
	Version          uint64
	Window           Window
	TransactionCount uint64 // Wallet-wide, across chains and operation kinds.
	CountReverted    bool
	Rate             RateLimit
	EVM              []domainevm.PolicyRules
}

func (r Rules) Clone() Rules {
	r.EVM = slices.Clone(r.EVM)
	for i := range r.EVM {
		r.EVM[i] = r.EVM[i].Clone()
	}
	return r
}

func (r Rules) Validate() error {
	if r.Version != RulesVersion || r.Window != Rolling24Hours && r.Window != UTCDay ||
		r.TransactionCount > domaincore.MaxVersion || r.Rate.WindowSeconds == 0 || r.Rate.WindowSeconds > 86400 ||
		r.Rate.MaxRequests > domaincore.MaxVersion || len(r.EVM) > MaxPolicyChains {
		return domaincore.ErrInvalidArgument
	}
	for i, rule := range r.EVM {
		if rule.Validate() != nil || i > 0 && r.EVM[i-1].Selection.Chain.Reference >= rule.Selection.Chain.Reference {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

type Scope struct {
	Environment string
	Wallet      domaincore.WalletRef // Original authority scope; forwarding preserves it.
	KeyRef      string
}

func (s Scope) Validate() error {
	if !domaincore.ValidToken(s.Environment, domaincore.MaxEnvironmentBytes) || s.Wallet.Validate() != nil || !domaincore.ValidToken(s.KeyRef, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// A manifest has exactly one designated Agent, with an explicit signed status.
// Revocation can preserve the old binding's identity without granting activity.
type AgentBinding struct {
	AgentID           string
	Key               identitymodel.CredentialKey
	CredentialVersion identitymodel.CredentialVersion
	BindingVersion    domaincore.StateVersion
	Status            identitymodel.CredentialStatus
	Scopes            []string
}

func (b AgentBinding) Validate() error {
	if !domaincore.ValidToken(b.AgentID, domaincore.MaxIdentifierBytes) || b.Key.Validate() != nil || !b.CredentialVersion.Valid() ||
		b.BindingVersion == 0 || uint64(b.BindingVersion) > domaincore.MaxVersion ||
		(b.Status != identitymodel.CredentialActive && b.Status != identitymodel.CredentialSuspended && b.Status != identitymodel.CredentialRevoked) ||
		len(b.Scopes) == 0 || len(b.Scopes) > identitymodel.MaxAgentScopes {
		return domaincore.ErrInvalidArgument
	}
	for i, scope := range b.Scopes {
		permission, ok := identitymodel.APIAction(scope).Permission()
		if !ok || permission.Principal != identitymodel.PrincipalAgent || permission.AgentScope != scope || i > 0 && b.Scopes[i-1] >= scope {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

type ManifestFields struct {
	Version                uint64
	Scope                  Scope
	PolicyVersion          domaincore.StateVersion
	PreviousPolicyHash     ManifestHash
	OwnerCredentialVersion identitymodel.CredentialVersion
	OwnerKeyID             identitymodel.SigningKeyID
	Agent                  AgentBinding
	NotBefore              identitymodel.MessageTime
	ExpiresAt              identitymodel.MessageTime // Exclusive, no clock-skew allowance.
	Rules                  Rules
}

func (f ManifestFields) clone() ManifestFields {
	f.Agent.Scopes = slices.Clone(f.Agent.Scopes)
	f.Rules = f.Rules.Clone()
	return f
}

type Manifest struct{ fields ManifestFields }

func NewManifest(fields ManifestFields) (Manifest, error) {
	m := Manifest{fields: fields}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	m.fields = fields.clone()
	return m, nil
}

func (m Manifest) Fields() ManifestFields { return m.fields.clone() }

func (m Manifest) Validate() error {
	f := m.fields
	if f.Version != ManifestVersion || f.Scope.Validate() != nil || f.PolicyVersion == 0 || uint64(f.PolicyVersion) > domaincore.MaxVersion ||
		(f.PolicyVersion == 1) != (f.PreviousPolicyHash == (ManifestHash{})) || !f.OwnerCredentialVersion.Valid() ||
		f.OwnerKeyID == (identitymodel.SigningKeyID{}) || f.Agent.Validate() != nil || f.OwnerKeyID == f.Agent.Key.KeyID ||
		f.NotBefore == 0 || f.ExpiresAt <= f.NotBefore || f.ExpiresAt > identitymodel.MaxMessageTime || f.Rules.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type SignedManifest struct {
	Manifest  Manifest
	Signature identitymodel.MessageSignature
}

func (m SignedManifest) Validate() error {
	if m.Signature == (identitymodel.MessageSignature{}) {
		return domaincore.ErrInvalidArgument
	}
	return m.Manifest.Validate()
}

// Only the explicit policy codec is a wire format. Zeroing on failed decoding
// prevents callers from accidentally reusing an older, valid policy.
func (Manifest) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrInvalidMessageEncoding }
func (m *Manifest) UnmarshalJSON([]byte) error {
	if m != nil {
		*m = Manifest{}
	}
	return domaincore.ErrInvalidMessageEncoding
}
