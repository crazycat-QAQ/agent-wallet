package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"slices"
	"strconv"
	"time"
)

const DomainOwnerRotationBody MessageDomain = "agent-wallet/owner-rotation-body/v1"

const DomainAgentRotationBody MessageDomain = "agent-wallet/agent-rotation-body/v1"

const DomainDeviceRotationBody MessageDomain = "agent-wallet/device-rotation-body/v1"

const DomainDeviceRotationStatement MessageDomain = "agent-wallet/device-rotation-statement/v1"

const DomainRotationResolutionBody MessageDomain = "agent-wallet/rotation-resolution-body/v1"

const RotationPossessionSession = "credential-rotation-v1"

type OwnerRotationBody struct {
	InstanceID                domaincore.InstanceID
	OperationID               domaincore.OperationID
	ExpectedCredentialVersion CredentialVersion
	ExpectedRecordVersion     domaincore.StateVersion
	PublicKey                 IdentityPublicKey
}

func (b OwnerRotationBody) Validate() error {
	if !b.InstanceID.Valid() || !b.OperationID.Valid() || !rotationVersions(b.ExpectedCredentialVersion, b.ExpectedRecordVersion) || b.PublicKey == (IdentityPublicKey{}) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type AgentRotationBody struct {
	Wallet                    domaincore.WalletRef
	OperationID               domaincore.OperationID
	AgentID                   string
	ExpectedCredentialVersion CredentialVersion
	ExpectedRecordVersion     domaincore.StateVersion
	ExpectedBindingVersion    domaincore.StateVersion
	PublicKey                 IdentityPublicKey
	Scopes                    []string
}

func (b AgentRotationBody) Clone() AgentRotationBody { b.Scopes = slices.Clone(b.Scopes); return b }

func (b AgentRotationBody) Validate() error {
	if b.Wallet.Validate() != nil || !b.OperationID.Valid() || !domaincore.ValidToken(b.AgentID, domaincore.MaxIdentifierBytes) || !rotationVersions(b.ExpectedCredentialVersion, b.ExpectedRecordVersion) || b.ExpectedBindingVersion == 0 || uint64(b.ExpectedBindingVersion) >= domaincore.MaxVersion || b.PublicKey == (IdentityPublicKey{}) || !validAgentScopes(b.Scopes) {
		return domaincore.ErrInvalidArgument
	}
	for _, scope := range b.Scopes {
		r, ok := APIAction(scope).Permission()
		if !ok || r.Principal != PrincipalAgent || r.AgentScope != scope {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

// Device key material is generated inside walletd after Owner authorization.
// The resulting old/new jointly signed statement binds the exact generated key
// to this command. Passwords, seeds and ciphertext are never part of this body.
type DeviceRotationBody struct {
	InstanceID                domaincore.InstanceID
	OperationID               domaincore.OperationID
	DeviceID                  string
	ExpectedCredentialVersion CredentialVersion
	ExpectedRecordVersion     domaincore.StateVersion
}

func (b DeviceRotationBody) Validate() error {
	if !b.InstanceID.Valid() || !b.OperationID.Valid() || !domaincore.ValidToken(b.DeviceID, domaincore.MaxIdentifierBytes) || !rotationVersions(b.ExpectedCredentialVersion, b.ExpectedRecordVersion) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func rotationVersions(credential CredentialVersion, record domaincore.StateVersion) bool {
	return credential.Valid() && uint64(credential) < domaincore.MaxVersion && record > 0 && uint64(record) < domaincore.MaxVersion
}

type DeviceRotationStatement struct {
	Body              DeviceRotationBody
	PreviousPublicKey IdentityPublicKey
	PublicKey         IdentityPublicKey
	OwnerCommandHash  MessageDigest
}

func (s DeviceRotationStatement) Validate() error {
	if s.Body.Validate() != nil || s.PreviousPublicKey == (IdentityPublicKey{}) || s.PublicKey == (IdentityPublicKey{}) || s.PreviousPublicKey == s.PublicKey || s.OwnerCommandHash == (MessageDigest{}) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func DeviceRotationSecret(id domaincore.InstanceID, version CredentialVersion) secretmodel.SecretKey {
	name := "device-identity-v" + strconv.FormatUint(uint64(version), 10)
	return secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: id}, Type: secretmodel.SecretDeviceAudit, LogicalKey: name}
}

type OwnerRotationRequest struct {
	Body          OwnerRotationBody
	Authorization SignedOwnerCommand
	NewOwnerProof SignedOwnerCommand
}

type AgentRotationRequest struct {
	Body          AgentRotationBody
	Authorization SignedOwnerCommand
	NewAgentProof SignedAgentRequest
}

type DeviceRotationRequest struct {
	Body          DeviceRotationBody
	Authorization SignedOwnerCommand
	Password      secretmodel.SecretBytes
}

type CredentialRotationRef struct {
	Scope       domaincore.OperationScope
	OperationID domaincore.OperationID
}

func (r CredentialRotationRef) Validate() error {
	if r.Scope.Validate() != nil || !r.OperationID.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable PUBLIC history, including the original Owner authorization and
// proof of possession/continuity. The bootstrap receipt and private key wrappers
// are not overwritten. Only Device records reference encrypted private material.
type CredentialRotationRecord struct {
	Ref                     CredentialRotationRef
	Subject                 ReplaySubject // New credential generation (>=2).
	OwnerBody               OwnerRotationBody
	AgentBody               AgentRotationBody
	DeviceBody              DeviceRotationBody
	Authorization           SignedOwnerCommand
	NewOwnerProof           SignedOwnerCommand
	NewAgentProof           SignedAgentRequest
	DeviceStatement         DeviceRotationStatement
	PreviousDeviceSignature MessageSignature
	DeviceSignature         MessageSignature
	PublicKey               IdentityPublicKey
	KeyID                   SigningKeyID
	CommandHash             MessageDigest
	ProofHash               MessageDigest
	SecretRef               secretmodel.SecretKey
	SecretVersion           domaincore.StateVersion
	CreatedAt               time.Time
}

func (r CredentialRotationRecord) Clone() CredentialRotationRecord {
	r.AgentBody = r.AgentBody.Clone()
	return r
}

func (r CredentialRotationRecord) PreviousVersion() CredentialVersion {
	switch r.Subject.Kind {
	case PrincipalOwner:
		return r.OwnerBody.ExpectedCredentialVersion
	case PrincipalAgent:
		return r.AgentBody.ExpectedCredentialVersion
	case PrincipalDevice:
		return r.DeviceBody.ExpectedCredentialVersion
	}
	return 0
}

func (r CredentialRotationRecord) PreviousRecordVersion() domaincore.StateVersion {
	switch r.Subject.Kind {
	case PrincipalOwner:
		return r.OwnerBody.ExpectedRecordVersion
	case PrincipalAgent:
		return r.AgentBody.ExpectedRecordVersion
	case PrincipalDevice:
		return r.DeviceBody.ExpectedRecordVersion
	}
	return 0
}

func (r CredentialRotationRecord) BindingVersion() domaincore.StateVersion {
	if r.Subject.Kind == PrincipalAgent {
		return r.AgentBody.ExpectedBindingVersion + 1
	}
	return 0
}

func (r CredentialRotationRecord) Validate() error {
	if r.Ref.Validate() != nil || r.Subject.Validate() != nil || r.Subject.CredentialVersion < 2 || r.Ref.Scope.InstanceID != r.Subject.InstanceID || r.Ref.Scope.WalletID != r.Subject.WalletID || r.PublicKey == (IdentityPublicKey{}) || IdentityKeyID(r.PublicKey) != r.KeyID || r.CommandHash == (MessageDigest{}) || r.ProofHash == (MessageDigest{}) || !domaincore.ValidTime(r.CreatedAt) || r.Authorization.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	m := r.Authorization.Message
	resource := MessageResource{Kind: ResourceInstance, InstanceID: r.Ref.Scope.InstanceID}
	if r.Ref.Scope.WalletID != "" {
		resource.Kind = ResourceWallet
		resource.WalletID = r.Ref.Scope.WalletID
	}
	if m.Header.Resource != resource || m.Request.RequestID != string(r.Ref.OperationID) {
		return domaincore.ErrScopeMismatch
	}
	zeroAgent := r.AgentBody.Wallet == (domaincore.WalletRef{}) && r.AgentBody.OperationID == "" && r.AgentBody.AgentID == "" && r.AgentBody.ExpectedCredentialVersion == 0 && r.AgentBody.ExpectedRecordVersion == 0 && r.AgentBody.ExpectedBindingVersion == 0 && r.AgentBody.PublicKey == (IdentityPublicKey{}) && len(r.AgentBody.Scopes) == 0
	switch r.Subject.Kind {
	case PrincipalOwner:
		b := r.OwnerBody
		if b.Validate() != nil || !zeroAgent || r.DeviceBody != (DeviceRotationBody{}) || b.InstanceID != r.Subject.InstanceID || b.OperationID != r.Ref.OperationID || b.PublicKey != r.PublicKey || r.Subject.PrincipalID != string(b.InstanceID) || m.Header.BodyType != "owner.rotate.v1" || CredentialVersion(m.Header.CredentialVersion) != b.ExpectedCredentialVersion || r.NewOwnerProof.Validate() != nil || r.NewAgentProof != (SignedAgentRequest{}) {
			return domaincore.ErrInvalidArgument
		}
	case PrincipalAgent:
		b := r.AgentBody
		if b.Validate() != nil || r.OwnerBody != (OwnerRotationBody{}) || r.DeviceBody != (DeviceRotationBody{}) || b.Wallet != (domaincore.WalletRef{InstanceID: r.Subject.InstanceID, WalletID: r.Subject.WalletID}) || b.OperationID != r.Ref.OperationID || b.AgentID != r.Subject.PrincipalID || b.PublicKey != r.PublicKey || m.Header.BodyType != "agent.rotate.v1" || r.NewAgentProof.Validate() != nil || r.NewOwnerProof != (SignedOwnerCommand{}) {
			return domaincore.ErrInvalidArgument
		}
	case PrincipalDevice:
		b := r.DeviceBody
		if b.Validate() != nil || r.OwnerBody != (OwnerRotationBody{}) || !zeroAgent || b.InstanceID != r.Subject.InstanceID || b.OperationID != r.Ref.OperationID || b.DeviceID != r.Subject.PrincipalID || m.Header.BodyType != "device.rotate.v1" || r.DeviceStatement.Validate() != nil || r.DeviceStatement.Body != b || r.DeviceStatement.PublicKey != r.PublicKey || r.DeviceStatement.OwnerCommandHash != r.CommandHash || r.PreviousDeviceSignature == (MessageSignature{}) || r.DeviceSignature == (MessageSignature{}) || r.NewOwnerProof != (SignedOwnerCommand{}) || r.NewAgentProof != (SignedAgentRequest{}) || r.SecretRef != DeviceRotationSecret(b.InstanceID, r.Subject.CredentialVersion) || r.SecretVersion != 1 {
			return domaincore.ErrInvalidArgument
		}
	default:
		return domaincore.ErrInvalidArgument
	}
	if r.Subject.CredentialVersion != r.PreviousVersion()+1 {
		return domaincore.ErrVersionConflict
	}
	if r.Subject.Kind != PrincipalDevice && (r.SecretRef != (secretmodel.SecretKey{}) || r.SecretVersion != 0 || r.DeviceStatement != (DeviceRotationStatement{}) || r.PreviousDeviceSignature != (MessageSignature{}) || r.DeviceSignature != (MessageSignature{})) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type RotationResolutionBody struct {
	InstanceID  domaincore.InstanceID
	OperationID domaincore.OperationID // This resolution request, not the old operation.
	Target      CredentialRotationRef
	Kind        PrincipalType
	BodyHash    MessageDigest
}

func (b RotationResolutionBody) Validate() error {
	if !b.InstanceID.Valid() || !b.OperationID.Valid() || b.Target.Validate() != nil || b.Target.Scope.InstanceID != b.InstanceID || b.OperationID == b.Target.OperationID || !b.Kind.Valid() || b.BodyHash == (MessageDigest{}) || ((b.Kind == PrincipalAgent) != (b.Target.Scope.WalletID != "")) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type RotationResolutionRequest struct {
	Body          RotationResolutionBody
	Authorization SignedOwnerCommand
}

type CredentialRotationResult struct {
	Ref               CredentialRotationRef
	Kind              PrincipalType
	SubjectID         string
	PreviousVersion   CredentialVersion
	CredentialVersion CredentialVersion
	BindingVersion    domaincore.StateVersion
	PublicKey         IdentityPublicKey
	KeyID             SigningKeyID
	Applied           bool
}

func (r CredentialRotationRecord) Result() CredentialRotationResult {
	return CredentialRotationResult{Ref: r.Ref, Kind: r.Subject.Kind, SubjectID: r.Subject.PrincipalID, PreviousVersion: r.PreviousVersion(), CredentialVersion: r.Subject.CredentialVersion, BindingVersion: r.BindingVersion(), PublicKey: r.PublicKey, KeyID: r.KeyID, Applied: true}
}
