package identity

import (
	"crypto/sha256"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"slices"
	"strings"
)

// CredentialVersion identifies an immutable identity generation. RecordVersion
// is a separate CAS counter for status changes to that generation.
type CredentialVersion uint64

func (v CredentialVersion) Valid() bool { return v > 0 && uint64(v) <= domaincore.MaxVersion }

// IdentityKeyID hashes PUBLIC bytes only. Callers still must use the strict
// identity adapter to validate canonical nonzero prime-order points at a trust
// boundary. This hash/shape check does not grant identity or validate a curve.
func IdentityKeyID(key IdentityPublicKey) SigningKeyID {
	h := sha256.New()
	h.Write([]byte("agent-wallet/ed25519-key-id/v1\x00"))
	h.Write(key[:])
	var id SigningKeyID
	copy(id[:], h.Sum(nil))
	return id
}

type AgentKeyLookup struct{ KeyID SigningKeyID }

type CredentialKey struct {
	PublicKey IdentityPublicKey
	KeyID     SigningKeyID
}

func (k CredentialKey) Validate() error {
	if k.PublicKey == (IdentityPublicKey{}) || k.KeyID == (SigningKeyID{}) || IdentityKeyID(k.PublicKey) != k.KeyID {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type CredentialStatus string

const CredentialCandidate CredentialStatus = "CANDIDATE"

const CredentialActive CredentialStatus = "ACTIVE"

const CredentialSuspended CredentialStatus = "SUSPENDED"

const CredentialRevoked CredentialStatus = "REVOKED"

func (s CredentialStatus) Valid() bool {
	return s == CredentialCandidate || s == CredentialActive || s == CredentialSuspended || s == CredentialRevoked
}

func (s CredentialStatus) CanTransitionTo(next CredentialStatus) bool {
	if !s.Valid() || !next.Valid() || s == CredentialRevoked {
		return false
	}
	if s == next {
		return true
	}
	switch s {
	case CredentialCandidate:
		return next == CredentialActive || next == CredentialRevoked
	case CredentialActive:
		return next == CredentialSuspended || next == CredentialRevoked
	case CredentialSuspended:
		return next == CredentialActive || next == CredentialRevoked
	}
	return false
}

type OwnerCredentialRef struct {
	InstanceID        domaincore.InstanceID
	CredentialVersion CredentialVersion
}

func (r OwnerCredentialRef) Validate() error {
	if !r.InstanceID.Valid() || !r.CredentialVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type DeviceSubjectRef struct {
	InstanceID domaincore.InstanceID
	DeviceID   string
}

func (r DeviceSubjectRef) Validate() error {
	if !r.InstanceID.Valid() || !domaincore.ValidToken(r.DeviceID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type DeviceCredentialRef struct {
	DeviceSubjectRef
	CredentialVersion CredentialVersion
}

func (r DeviceCredentialRef) Validate() error {
	if err := r.DeviceSubjectRef.Validate(); err != nil {
		return err
	}
	if !r.CredentialVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type AgentCredentialRef struct {
	Wallet            domaincore.WalletRef
	AgentID           string
	CredentialVersion CredentialVersion
}

func (r AgentCredentialRef) Validate() error {
	if err := r.Wallet.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(r.AgentID, domaincore.MaxIdentifierBytes) || !r.CredentialVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type OwnerCredential struct {
	Ref    OwnerCredentialRef
	Key    CredentialKey
	Status CredentialStatus
	domaincore.RecordVersion
}

type DeviceCredential struct {
	Ref               DeviceCredentialRef // InstanceID is the registry owner, not the peer's ID.
	SubjectInstanceID domaincore.InstanceID
	NodeRole          domaincore.NodeRole
	Key               CredentialKey
	Status            CredentialStatus
	SecretRef         secretmodel.SecretKey // Present only for this instance's OWN device.
	SecretVersion     domaincore.StateVersion
	domaincore.RecordVersion
}

type AgentCredential struct {
	Ref            AgentCredentialRef
	BindingVersion domaincore.StateVersion // Monotonic across ALL Agents of the same wallet.
	Key            CredentialKey
	Scopes         []string
	Status         CredentialStatus
	domaincore.RecordVersion
}

func (v AgentCredential) Clone() AgentCredential { v.Scopes = slices.Clone(v.Scopes); return v }

func credentialShape(key CredentialKey, status CredentialStatus, record domaincore.RecordVersion) error {
	if err := key.Validate(); err != nil {
		return err
	}
	if !status.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return record.Validate()
}

func (v OwnerCredential) Validate() error {
	if err := v.Ref.Validate(); err != nil {
		return err
	}
	return credentialShape(v.Key, v.Status, v.RecordVersion)
}

func (v DeviceCredential) Validate() error {
	if err := v.Ref.Validate(); err != nil {
		return err
	}
	if !v.SubjectInstanceID.Valid() || !v.NodeRole.IsInstanceRole() {
		return domaincore.ErrInvalidArgument
	}
	if v.SubjectInstanceID == v.Ref.InstanceID {
		if v.SecretRef.Validate() != nil || v.SecretRef.Scope != (secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: v.Ref.InstanceID}) || v.SecretRef.Type != secretmodel.SecretDeviceAudit || v.SecretVersion == 0 || uint64(v.SecretVersion) > domaincore.MaxVersion {
			return domaincore.ErrScopeMismatch
		}
	} else if v.SecretRef != (secretmodel.SecretKey{}) || v.SecretVersion != 0 {
		return domaincore.ErrScopeMismatch
	}
	return credentialShape(v.Key, v.Status, v.RecordVersion)
}

const MaxAgentScopes = 16

// v1 stores bounded labels in the four Agent capability families. Exact actions
// and Owner-signed manifest authority are checked by later authorizers, never
// inferred from these strings. Owner/Admin/Recovery labels are not Agent scopes.
func validAgentScopes(scopes []string) bool {
	if len(scopes) == 0 || len(scopes) > MaxAgentScopes {
		return false
	}
	for i, s := range scopes {
		if len(s) > 64 || i > 0 && scopes[i-1] >= s {
			return false
		}
		if strings.HasPrefix(s, "wallet.") && s != "wallet.read" {
			return false
		}
		parts := strings.Split(s, ".")
		if len(parts) < 2 {
			return false
		}
		if parts[0] != "wallet" && parts[0] != "address" && parts[0] != "transaction" && parts[0] != "events" {
			return false
		}
		for _, p := range parts {
			if len(p) == 0 || p[0] < 'a' || p[0] > 'z' {
				return false
			}
			for _, c := range p {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
	}
	return true
}

func (v AgentCredential) Validate() error {
	if err := v.Ref.Validate(); err != nil {
		return err
	}
	if v.BindingVersion == 0 || uint64(v.BindingVersion) > domaincore.MaxVersion || !validAgentScopes(v.Scopes) {
		return domaincore.ErrInvalidArgument
	}
	return credentialShape(v.Key, v.Status, v.RecordVersion)
}

func credentialCreate(status CredentialStatus, record domaincore.RecordVersion) error {
	if status != CredentialCandidate && status != CredentialActive {
		return domaincore.ErrInvalidTransition
	}
	return record.ValidateCreate()
}

func (v OwnerCredential) ValidateCreate() error {
	if err := v.Validate(); err != nil {
		return err
	}
	return credentialCreate(v.Status, v.RecordVersion)
}

func (v DeviceCredential) ValidateCreate() error {
	if err := v.Validate(); err != nil {
		return err
	}
	return credentialCreate(v.Status, v.RecordVersion)
}

func (v AgentCredential) ValidateCreate() error {
	if err := v.Validate(); err != nil {
		return err
	}
	return credentialCreate(v.Status, v.RecordVersion)
}

func credentialUpdate(expected domaincore.StateVersion, oldStatus, newStatus CredentialStatus, oldRecord, newRecord domaincore.RecordVersion) error {
	if err := oldRecord.ValidateUpdate(expected, newRecord); err != nil {
		return err
	}
	if !oldStatus.CanTransitionTo(newStatus) {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

func (v OwnerCredential) ValidateUpdate(expected domaincore.StateVersion, next OwnerCredential) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if v.Ref != next.Ref || v.Key != next.Key {
		return domaincore.ErrImmutableField
	}
	return credentialUpdate(expected, v.Status, next.Status, v.RecordVersion, next.RecordVersion)
}

func (v DeviceCredential) ValidateUpdate(expected domaincore.StateVersion, next DeviceCredential) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if v.Ref != next.Ref || v.SubjectInstanceID != next.SubjectInstanceID || v.NodeRole != next.NodeRole || v.Key != next.Key || v.SecretRef != next.SecretRef || v.SecretVersion != next.SecretVersion {
		return domaincore.ErrImmutableField
	}
	return credentialUpdate(expected, v.Status, next.Status, v.RecordVersion, next.RecordVersion)
}

func (v AgentCredential) ValidateUpdate(expected domaincore.StateVersion, next AgentCredential) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if v.Ref != next.Ref || v.BindingVersion != next.BindingVersion || v.Key != next.Key || !slices.Equal(v.Scopes, next.Scopes) {
		return domaincore.ErrImmutableField
	}
	return credentialUpdate(expected, v.Status, next.Status, v.RecordVersion, next.RecordVersion)
}
