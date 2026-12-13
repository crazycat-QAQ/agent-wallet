package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type PrincipalType string

const PrincipalAgent PrincipalType = "agent"

const PrincipalOwner PrincipalType = "owner"

const PrincipalDevice PrincipalType = "device"

func (p PrincipalType) Valid() bool {
	return p == PrincipalAgent || p == PrincipalOwner || p == PrincipalDevice
}

// PrincipalContext is an immutable in-process AUTHENTICATION snapshot. The
// application authenticator supplies the private implementation; there is no
// exported claims constructor or deserialization path. It is not a bearer token,
// replay-consumption receipt, transport identity, or business authorization.
// Scopes returns a detached copy; structs/arrays return by value. Versions and
// signed expiry must be rechecked at later sensitive/transactional boundaries.
type PrincipalContext interface {
	PrincipalType() PrincipalType
	PrincipalID() string
	RegistryInstanceID() domaincore.InstanceID
	SubjectInstanceID() domaincore.InstanceID
	Resource() MessageResource
	Scopes() []string
	CredentialVersion() CredentialVersion
	CredentialRecordVersion() domaincore.StateVersion
	BindingVersion() domaincore.StateVersion
	DeviceRole() domaincore.NodeRole
	KeyID() SigningKeyID
	MessageDomain() MessageDomain
	BodyType() BodyType
	BodyHash() MessageDigest // Signed commitment; actual business body not checked here.
	RequestBinding() RequestBinding
	IssuedAt() MessageTime
	Expiry() MessageTime
	SigningHash() MessageDigest // Message-only hash, including Owner chain semantics.
	ProofHash() MessageDigest   // Versioned hash of the complete signed envelope.
	ReplayProof() ReplayProof   // Only fields copied from the verified message.
}
