package quota

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const AuthorizationDomain = "agent-wallet/authorization-receipt/v1"
const SignedAuthorizationDomain = "agent-wallet/signed-authorization-receipt/v1"

type Hash [32]byte
type Authority struct {
	InstanceID  core.InstanceID
	Environment string
	Actor       core.NodeRole
	DeviceID    string
	KeyID       identity.SigningKeyID
	Version     core.StateVersion
}

func (a Authority) Validate() error {
	if !a.InstanceID.Valid() || !core.ValidToken(a.Environment, core.MaxEnvironmentBytes) || a.Actor != core.RoleLocal && a.Actor != core.RolePolicy || !core.ValidToken(a.DeviceID, core.MaxIdentifierBytes) || a.KeyID == (identity.SigningKeyID{}) || a.Version == 0 || uint64(a.Version) > core.MaxVersion {
		return core.ErrInvalidArgument
	}
	return nil
}

type AuthorizationReceipt struct {
	Version            uint64
	Kind               string // v1 only "agent". Owner recovery requires a separate verifier.
	Reservation        Entry  // Original immutable RESERVED snapshot, including usage/expiry.
	IntentProofHash    [32]byte
	RulesHash          policy.RulesHash
	Agent              job.AgentBinding
	JobVersion         core.StateVersion
	AgentRecordVersion core.StateVersion
	WalletVersion      core.StateVersion
	Sequence           core.StateVersion
	Authority          Authority
	CreatedAt          time.Time
}

func (r AuthorizationReceipt) Validate() error {
	if r.Version != 1 || r.Kind != "agent" || r.Reservation.Validate() != nil || r.Reservation.Source != "" || r.Reservation.State != Reserved || r.IntentProofHash == [32]byte{} || r.RulesHash == (policy.RulesHash{}) || r.Agent.Validate() != nil || r.Agent.Credential.Wallet != r.Reservation.Ref.Wallet || r.JobVersion != 3 || r.AgentRecordVersion == 0 || uint64(r.AgentRecordVersion) > core.MaxVersion || r.WalletVersion == 0 || uint64(r.WalletVersion) > core.MaxVersion || r.Sequence == 0 || uint64(r.Sequence) > core.MaxVersion || r.Authority.Validate() != nil || r.Authority.InstanceID != r.Reservation.Ref.Wallet.InstanceID || r.Authority.Environment != r.Reservation.Ref.Environment || !r.CreatedAt.Equal(r.Reservation.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type SignedAuthorization struct {
	Receipt   AuthorizationReceipt
	Signature identity.MessageSignature
}

func (r SignedAuthorization) Validate() error {
	if r.Receipt.Validate() != nil || r.Signature == (identity.MessageSignature{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Immutable original reservation can be compared with a later Released/Exposure
// entry; state/version and settlement never rewrite its authorization.
func SameReservation(a, b Entry) bool {
	if a.Source != b.Source || (a.GrantHash == nil) != (b.GrantHash == nil) || a.GrantHash != nil && *a.GrantHash != *b.GrantHash {
		return false
	}
	if a.Ref != b.Ref || a.ID != b.ID || a.Plan != b.Plan || a.PolicyVersion != b.PolicyVersion || a.PolicyHash != b.PolicyHash || a.ProofHash != b.ProofHash || a.Slot != b.Slot || !a.CreatedAt.Equal(b.CreatedAt) || !a.ValidUntil.Equal(b.ValidUntil) {
		return false
	}
	return SameUsage(a.EVM, b.EVM)
}

func SameUsage(a, b evm.PolicyUsage) bool {
	if a.FeeContract != b.FeeContract || a.Operation != b.Operation || a.Accounting != b.Accounting || a.NativeMetadata != b.NativeMetadata || a.NativeValue != b.NativeValue || a.MaximumGasCost != b.MaximumGasCost || (a.Token == nil) != (b.Token == nil) || (a.Trusted == nil) != (b.Trusted == nil) {
		return false
	}
	if a.Token != nil && *a.Token != *b.Token {
		return false
	}
	return a.Trusted == nil || *a.Trusted == *b.Trusted
}

// No generic state setter: only pre-Gate reservation release or transfer to
// exposure, then trustworthy settlement. Exposure never expires or releases.
func (e Entry) ValidateUpdate(next Entry) error {
	if e.Validate() != nil || next.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if !SameReservation(e, next) {
		return core.ErrImmutableField
	}
	if uint64(e.Version) >= core.MaxVersion || next.Version != e.Version+1 || next.UpdatedAt.Before(e.UpdatedAt) {
		return core.ErrVersionConflict
	}
	if e.State == Reserved && (next.State == Released || next.State == Exposed) || e.State == Exposed && next.State == Settled {
		return nil
	}
	return core.ErrInvalidTransition
}
