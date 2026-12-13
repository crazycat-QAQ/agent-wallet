package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Transaction-bound public identity history, not an enrollment/rotation API.
// Create appends the next credential generation at CAS version 1. Key, subject,
// scopes and secret reference are immutable within a generation; CAS changes
// status only and increments RecordVersion, never CredentialVersion. Revoked
// generations cannot reactivate. Activation requires the latest generation and
// Agent BindingVersion; unique constraints allow one active Owner, one active
// generation per Device, and one active Agent per Wallet. Secrets stay encrypted.
//
// These operations do NOT supply Owner authorization, public-point validation,
// peer trust, Wallet binding, manifest verification, replay or runtime revocation.
// Authorized application flows must compose these and metadata CAS atomically,
// and revoke affected handles before changing active credentials.
type IdentityRepository interface {
	DiscoveryKey(context.Context, domaincore.InstanceID, identitymodel.AgentKeyLookup) (identitymodel.CredentialKey, error)
	DiscoveryWallets(context.Context, domaincore.InstanceID, identitymodel.AgentKeyLookup) ([]domaincore.WalletID, error)
	ReservedPolicyVersion(context.Context, domaincore.WalletRef) (domaincore.StateVersion, error)
	ReserveAgentWallet(context.Context, domaincore.WalletRef, identitymodel.CredentialKey, domaincore.OperationID, domaincore.StateVersion) error
	ReleaseAgentReservation(context.Context, domaincore.InstanceID, domaincore.OperationID) error
	ClaimAgentWallet(context.Context, domaincore.WalletRef, identitymodel.CredentialKey) error
	CreateOwner(context.Context, identitymodel.OwnerCredential) error
	GetOwner(context.Context, identitymodel.OwnerCredentialRef) (identitymodel.OwnerCredential, error)
	GetActiveOwner(context.Context, domaincore.InstanceID) (identitymodel.OwnerCredential, error)
	CompareAndSetOwner(context.Context, domaincore.StateVersion, identitymodel.OwnerCredential) error
	CreateDevice(context.Context, identitymodel.DeviceCredential) error
	GetDevice(context.Context, identitymodel.DeviceCredentialRef) (identitymodel.DeviceCredential, error)
	GetActiveDevice(context.Context, identitymodel.DeviceSubjectRef) (identitymodel.DeviceCredential, error)
	CompareAndSetDevice(context.Context, domaincore.StateVersion, identitymodel.DeviceCredential) error
	CreateAgent(context.Context, identitymodel.AgentCredential) error
	GetAgent(context.Context, identitymodel.AgentCredentialRef) (identitymodel.AgentCredential, error)
	GetActiveAgent(context.Context, domaincore.WalletRef) (identitymodel.AgentCredential, error)
	// History reads include revoked/suspended credentials. Not having an ACTIVE
	// Agent never proves that the wallet/subject has no previous generations.
	GetLatestAgent(context.Context, domaincore.WalletRef, string) (identitymodel.AgentCredential, error)
	GetLatestAgentBinding(context.Context, domaincore.WalletRef) (identitymodel.AgentCredential, error)
	GetLatestAgentForKey(context.Context, domaincore.WalletRef, string, identitymodel.CredentialKey) (identitymodel.AgentCredential, error)
	CompareAndSetAgent(context.Context, domaincore.StateVersion, identitymodel.AgentCredential) error
}
