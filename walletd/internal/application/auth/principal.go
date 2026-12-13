package auth

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"slices"
)

// All fields are private, detached from input/repository buffers, and immutable
// after authentication. Package trust is the boundary, not hostile Go code in
// the same process. No constructor accepting unverified external claims exists.
type principalContext struct {
	kind              identitymodel.PrincipalType
	id                string
	registry, subject domaincore.InstanceID
	resource          identitymodel.MessageResource
	scopes            []string
	credential        identitymodel.CredentialVersion
	record, binding   domaincore.StateVersion
	role              domaincore.NodeRole
	header            identitymodel.MessageHeader
	request           identitymodel.RequestBinding
	issued, expiry    identitymodel.MessageTime
	signing, proof    identitymodel.MessageDigest
	replay            identitymodel.ReplayProof
}

var _ identitymodel.PrincipalContext = (*principalContext)(nil)

func (p *principalContext) PrincipalType() identitymodel.PrincipalType { return p.kind }

func (p *principalContext) PrincipalID() string { return p.id }

func (p *principalContext) RegistryInstanceID() domaincore.InstanceID { return p.registry }

func (p *principalContext) SubjectInstanceID() domaincore.InstanceID { return p.subject }

func (p *principalContext) Resource() identitymodel.MessageResource { return p.resource }

func (p *principalContext) Scopes() []string { return slices.Clone(p.scopes) }

func (p *principalContext) CredentialVersion() identitymodel.CredentialVersion { return p.credential }

func (p *principalContext) CredentialRecordVersion() domaincore.StateVersion { return p.record }

func (p *principalContext) BindingVersion() domaincore.StateVersion { return p.binding }

func (p *principalContext) DeviceRole() domaincore.NodeRole { return p.role }

func (p *principalContext) KeyID() identitymodel.SigningKeyID { return p.header.KeyID }

func (p *principalContext) MessageDomain() identitymodel.MessageDomain { return p.header.Domain }

func (p *principalContext) BodyType() identitymodel.BodyType { return p.header.BodyType }

func (p *principalContext) BodyHash() identitymodel.MessageDigest { return p.header.BodyHash }

func (p *principalContext) RequestBinding() identitymodel.RequestBinding { return p.request }

func (p *principalContext) IssuedAt() identitymodel.MessageTime { return p.issued }

func (p *principalContext) Expiry() identitymodel.MessageTime { return p.expiry }

func (p *principalContext) SigningHash() identitymodel.MessageDigest { return p.signing }

func (p *principalContext) ProofHash() identitymodel.MessageDigest { return p.proof }

func (p *principalContext) ReplayProof() identitymodel.ReplayProof { return p.replay }

func (*principalContext) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrPrincipalEncoding }

func (*principalContext) MarshalText() ([]byte, error) { return nil, domaincore.ErrPrincipalEncoding }

func (*principalContext) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrPrincipalEncoding }

func (*principalContext) GobEncode() ([]byte, error) { return nil, domaincore.ErrPrincipalEncoding }
