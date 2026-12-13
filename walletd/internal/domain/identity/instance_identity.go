package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"time"
)

const BodyInstanceInit BodyType = "instance.initialize.v1"

const DomainInstanceInitIntent MessageDomain = "agent-wallet/instance-init-intent/v1"

const InstanceInitIdentityKey = "initialize-identity-v1"

// InstanceInitIntent is public, immutable bootstrap intent. Passwords and their
// hashes never enter this body. OperationID is the ORIGINAL key-stage operation.
// Version 1 registers Owner credential 1 and two independent Ed25519 seeds.
type InstanceInitIntent struct {
	InstanceInitParameters
	OperationID    domaincore.OperationID
	OwnerPublicKey IdentityPublicKey
}

func (v InstanceInitIntent) Validate() error {
	if err := v.InstanceInitParameters.Validate(); err != nil {
		return err
	}
	if !v.OperationID.Valid() || v.OwnerPublicKey == (IdentityPublicKey{}) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// A valid self-signature proves possession, NOT authority to select the first
// Owner. Only the trusted, OS-protected installer may invoke this use case.
type InstanceIdentityInitRequest struct {
	Intent        InstanceInitIntent
	Authorization SignedOwnerCommand
	Password      secretmodel.SecretBytes
}

func (v InstanceIdentityInitRequest) Validate() error {
	if err := v.Intent.Validate(); err != nil {
		return err
	}
	if err := v.Authorization.Validate(); err != nil {
		return err
	}
	if v.Password.Len() == 0 || v.Password.Len() > secretmodel.MaxPasswordBytes {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable reservation written before generating identity seeds. It prevents
// an interrupted initialization from silently adopting a different Owner.
type InstanceInitBinding struct {
	Intent    InstanceInitIntent
	BodyHash  MessageDigest
	CreatedAt time.Time
}

func (v InstanceInitBinding) Validate() error {
	if err := v.Intent.Validate(); err != nil {
		return err
	}
	if v.BodyHash == (MessageDigest{}) || !domaincore.ValidTime(v.CreatedAt) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable INITIAL identity receipt, not a mutable credential registry. Later
// rotation must keep this receipt and introduce versioned active credentials.
// The successful Owner command is genesis (sequence 1) for the later replay
// chain. Its hash must seed that chain; normal commands cannot restart at 1.
type InstanceIdentityRecord struct {
	InstanceID       domaincore.InstanceID
	OperationID      domaincore.OperationID
	DevicePublicKey  IdentityPublicKey
	DeviceKeyID      SigningKeyID
	AuditPublicKey   IdentityPublicKey
	AuditKeyID       SigningKeyID
	OwnerCommandHash MessageDigest
	CreatedAt        time.Time
}

func (v InstanceIdentityRecord) Validate() error {
	if !v.InstanceID.Valid() || !v.OperationID.Valid() || !domaincore.ValidTime(v.CreatedAt) ||
		v.DevicePublicKey == (IdentityPublicKey{}) || v.AuditPublicKey == (IdentityPublicKey{}) ||
		v.DevicePublicKey == v.AuditPublicKey || v.DeviceKeyID == (SigningKeyID{}) ||
		v.AuditKeyID == (SigningKeyID{}) || v.DeviceKeyID == v.AuditKeyID ||
		v.OwnerCommandHash == (MessageDigest{}) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Fixed references are independent of caller-controlled names and distinct in
// authenticated AAD. Both seeds use the existing instance/device-audit purpose.
func (v InstanceIdentityRecord) DeviceSecret() secretmodel.SecretKey {
	return initialIdentitySecret(v.InstanceID, "device-identity-v1")
}

func (v InstanceIdentityRecord) AuditSecret() secretmodel.SecretKey {
	return initialIdentitySecret(v.InstanceID, "audit-identity-v1")
}

func initialIdentitySecret(id domaincore.InstanceID, name string) secretmodel.SecretKey {
	return secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: id}, Type: secretmodel.SecretDeviceAudit, LogicalKey: name}
}

type InstanceIdentityInitResult struct {
	Progress       InstanceInitResult
	OwnerPublicKey IdentityPublicKey
	OwnerKeyID     SigningKeyID
	Identity       InstanceIdentityRecord
}
