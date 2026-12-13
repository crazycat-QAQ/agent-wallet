package policy

import (
	"time"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const DomainActivationBody = "agent-wallet/policy-activation-body/v1"
const DomainActivationResolution = "agent-wallet/policy-activation-resolution/v1"
const DomainAgentPossessionHash = "agent-wallet/policy-agent-possession-proof/v1"

type ActivationBody struct {
	Scope          Scope
	OperationID    core.OperationID
	ManifestHash   ManifestHash
	PossessionHash identity.MessageDigest // Explicit zero only when no proof is supplied.
}

func (b ActivationBody) Validate() error {
	if b.Scope.Validate() != nil || !b.OperationID.Valid() || b.ManifestHash == (ManifestHash{}) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (b ActivationBody) Ref() core.OperationRef {
	return core.OperationRef{Scope: core.OperationScope{InstanceID: b.Scope.Wallet.InstanceID, WalletID: b.Scope.Wallet.WalletID}, OperationID: b.OperationID}
}

type ActivationRequest struct {
	OperationID   core.OperationID
	Signed        SignedManifest
	Possession    identity.SignedAgentRequest
	Authorization identity.SignedOwnerCommand
}

func (q ActivationRequest) Validate() error {
	if !q.OperationID.Valid() || q.Signed.Validate() != nil || q.Authorization.Validate() != nil {
		return core.ErrInvalidArgument
	}
	f := q.Signed.Manifest.Fields()
	m := q.Authorization.Message
	if m.Header.BodyType != "policy.write.v1" || m.Header.Environment != f.Scope.Environment || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: f.Scope.Wallet.InstanceID, WalletID: f.Scope.Wallet.WalletID}) || m.Request.RequestID != string(q.OperationID) || m.Header.KeyID != f.OwnerKeyID || identity.CredentialVersion(m.Header.CredentialVersion) != f.OwnerCredentialVersion {
		return core.ErrScopeMismatch
	}
	if q.Possession != (identity.SignedAgentRequest{}) && q.Possession.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type ActivationResolutionBody struct {
	Scope             Scope
	OperationID       core.OperationID // New query operation, signed by CURRENT Owner.
	TargetOperationID core.OperationID
	TargetBodyHash    identity.MessageDigest
}

func (b ActivationResolutionBody) Validate() error {
	if b.Scope.Validate() != nil || !b.OperationID.Valid() || !b.TargetOperationID.Valid() || b.OperationID == b.TargetOperationID || b.TargetBodyHash == (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (b ActivationResolutionBody) Target() core.OperationRef {
	return core.OperationRef{Scope: core.OperationScope{InstanceID: b.Scope.Wallet.InstanceID, WalletID: b.Scope.Wallet.WalletID}, OperationID: b.TargetOperationID}
}

type ActivationResolutionRequest struct {
	Body          ActivationResolutionBody
	Authorization identity.SignedOwnerCommand
}

type RecordRef struct {
	Wallet  core.WalletRef
	Version core.StateVersion
}

func (r RecordRef) Validate() error {
	if r.Wallet.Validate() != nil || r.Version == 0 || uint64(r.Version) > core.MaxVersion {
		return core.ErrInvalidArgument
	}
	return nil
}

// Records contain public signed policies only. RootIdentityHash permanently
// binds the policy history to the resolved root, independent of UI names.
type Record struct {
	Signed                SignedManifest
	Hash                  ManifestHash
	RootIdentityHash      [32]byte
	ActivationOperationID core.OperationID
	CreatedAt             time.Time
}

func (r Record) Ref() RecordRef {
	f := r.Signed.Manifest.Fields()
	return RecordRef{Wallet: f.Scope.Wallet, Version: f.PolicyVersion}
}
func (r Record) Head() Head {
	f := r.Signed.Manifest.Fields()
	return Head{Scope: f.Scope, Version: f.PolicyVersion, Hash: r.Hash}
}
func (r Record) Validate() error {
	if r.Signed.Validate() != nil || r.Hash == (ManifestHash{}) || r.RootIdentityHash == ([32]byte{}) || !r.ActivationOperationID.Valid() || !core.ValidTime(r.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type ActivationResult struct {
	Ref                     core.OperationRef
	PolicyVersion           core.StateVersion
	ManifestHash            ManifestHash
	AgentID                 string
	CredentialVersion       identity.CredentialVersion
	BindingVersion          core.StateVersion
	CredentialRecordVersion core.StateVersion
	AgentStatus             identity.CredentialStatus
	WalletState             core.WalletState
	WalletVersion           core.StateVersion
	Changed                 bool
	BindingChange           BindingChangeKind
}

func (r ActivationResult) Validate() error {
	if r.Ref.Validate() != nil || r.Ref.Scope.WalletID == "" || r.PolicyVersion == 0 || uint64(r.PolicyVersion) > core.MaxVersion || r.ManifestHash == (ManifestHash{}) || !core.ValidToken(r.AgentID, core.MaxIdentifierBytes) || !r.CredentialVersion.Valid() || r.BindingVersion == 0 || uint64(r.BindingVersion) > core.MaxVersion || r.CredentialRecordVersion == 0 || uint64(r.CredentialRecordVersion) > core.MaxVersion || r.WalletVersion == 0 || uint64(r.WalletVersion) > core.MaxVersion || (r.WalletState != core.WalletLocked && r.WalletState != core.WalletActive) || (r.AgentStatus != identity.CredentialActive && r.AgentStatus != identity.CredentialSuspended && r.AgentStatus != identity.CredentialRevoked) {
		return core.ErrInvalidArgument
	}
	switch r.BindingChange {
	case BindingKeep, BindingEnroll, BindingReplace, BindingRotate, BindingSuspend, BindingResume, BindingRevoke:
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

// Immutable receipt for an individual Owner command, including no-op policy
// writes. Its authenticated Operation/Replay result commits in the same UOW.
type ActivationRecord struct {
	Body             ActivationBody
	BodyHash         identity.MessageDigest
	Request          ActivationRequest
	Before           Head
	RootIdentityHash [32]byte
	CommandHash      identity.MessageDigest
	ProofHash        identity.MessageDigest
	Result           ActivationResult
	CreatedAt        time.Time
}

func (r ActivationRecord) Validate() error {
	if r.Body.Validate() != nil || r.Request.Validate() != nil || r.Before.Validate() != nil || r.Result.Validate() != nil || r.BodyHash == (identity.MessageDigest{}) || r.RootIdentityHash == ([32]byte{}) || r.CommandHash == (identity.MessageDigest{}) || r.ProofHash == (identity.MessageDigest{}) || !core.ValidTime(r.CreatedAt) {
		return core.ErrInvalidArgument
	}
	f := r.Request.Signed.Manifest.Fields()
	m := r.Request.Authorization.Message
	if r.Body.Scope != f.Scope || r.Body.OperationID != r.Request.OperationID || r.Body.Scope != r.Before.Scope || r.Result.Ref != r.Body.Ref() || r.Result.PolicyVersion != f.PolicyVersion || r.Result.ManifestHash != r.Body.ManifestHash || r.Result.AgentID != f.Agent.AgentID || r.Result.CredentialVersion != f.Agent.CredentialVersion || r.Result.BindingVersion != f.Agent.BindingVersion || r.Result.AgentStatus != f.Agent.Status || m.Header.BodyHash != r.BodyHash || (r.Request.Possession == (identity.SignedAgentRequest{})) != (r.Body.PossessionHash == (identity.MessageDigest{})) {
		return core.ErrScopeMismatch
	}
	transition, err := CheckVersion(r.Before, r.Request.Signed.Manifest, r.Body.ManifestHash)
	if err != nil {
		return err
	}
	if r.Result.Changed != (transition != Unchanged) {
		return core.ErrInvalidArgument
	}
	return nil
}

type ActivationResolutionResult struct {
	Target     core.OperationRef
	BodyHash   identity.MessageDigest
	Applied    bool
	Activation ActivationResult // Zero when no committed receipt exists.
}
