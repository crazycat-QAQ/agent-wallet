package mpcsession

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

const MaxSessionLifetimeMillis identity.MessageTime = 10 * 60 * 1000

type Participant struct {
	Device  pairing.Device
	PartyID string
}

func (p Participant) Validate() error {
	if p.Device.Validate() != nil || !token(p.PartyID) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (p Participant) Sender() Sender {
	return Sender{InstanceID: p.Device.Instance, DeviceID: p.Device.DeviceID, PartyID: p.PartyID, Role: p.Device.Role, KeyID: p.Device.Key.KeyID, CredentialVersion: p.Device.CredentialVersion}
}

// Immutable declarations, not authenticated capabilities. The coordinator must
// resolve current signed binding and operation proofs before persisting/opening.
type Descriptor struct {
	Scope                Scope
	Local, Policy        Participant
	Coordinator          core.InstanceID
	CreatedAt, ExpiresAt identity.MessageTime
}

func (d Descriptor) Validate() error {
	if d.Scope.Validate() != nil || d.Local.Validate() != nil || d.Policy.Validate() != nil || (pairing.Devices{Local: d.Local.Device, Policy: d.Policy.Device}).Validate() != nil || d.Local.PartyID == d.Policy.PartyID || d.Coordinator != d.Local.Device.Instance || d.CreatedAt == 0 || d.ExpiresAt <= d.CreatedAt || d.ExpiresAt > identity.MaxMessageTime || d.ExpiresAt-d.CreatedAt > MaxSessionLifetimeMillis {
		return core.ErrInvalidArgument
	}
	if !((d.Scope.ParticipantSet[0] == d.Local.PartyID && d.Scope.ParticipantSet[1] == d.Policy.PartyID) || (d.Scope.ParticipantSet[1] == d.Local.PartyID && d.Scope.ParticipantSet[0] == d.Policy.PartyID)) {
		return core.ErrScopeMismatch
	}
	return nil
}
func (d Descriptor) ValidateAt(now identity.MessageTime) error {
	if d.Validate() != nil || now == 0 || now > identity.MaxMessageTime {
		return core.ErrInvalidArgument
	}
	if now < d.CreatedAt || now >= d.ExpiresAt {
		return core.ErrAuthenticationExpired
	}
	return nil
}

// Binding and its canonical hash must come from the same trusted current
// repository snapshot. This comparison itself verifies no Owner signature,
// activation/revocation status, operation proof or mathematical config.
func (d Descriptor) ValidateForBinding(b pairing.WalletPeerBinding, hash identity.MessageDigest) error {
	if d.Validate() != nil || b.Validate() != nil || hash == (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	if d.Scope.Environment != b.Environment || d.Scope.WalletID != b.WalletID || d.Scope.KeyRef != b.KeyRef || d.Scope.ProtocolID != b.ProtocolID || d.Scope.WalletBindingVersion != b.Version || d.Scope.WalletBindingHash != hash || d.Scope.ParticipantSet != b.ParticipantSet || d.Local.Device != b.Devices.Local || d.Policy.Device != b.Devices.Policy || d.Local.PartyID != b.LocalPartyID || d.Policy.PartyID != b.PolicyPartyID || d.CreatedAt < b.IssuedAt || d.ExpiresAt > b.ExpiresAt {
		return core.ErrScopeMismatch
	}
	return nil
}

// Checks exact sender and immutable scope only. The receiver must separately
// verify Device signature, payload hash, current authorization and dedup before
// passing a message to Protocol.CanAccept for round ordering.
func (d Descriptor) ValidateHeader(h Header, expectedRole core.NodeRole, now identity.MessageTime) error {
	if err := d.ValidateAt(now); err != nil {
		return err
	}
	if err := h.ValidateAt(now); err != nil {
		return err
	}
	if !expectedRole.Valid() {
		return core.ErrInvalidArgument
	}
	expected := d.Local.Sender()
	if expectedRole == core.RolePolicy {
		expected = d.Policy.Sender()
	}
	if h.Scope != d.Scope || h.Sender != expected || h.IssuedAt < d.CreatedAt || h.ExpiresAt > d.ExpiresAt {
		return core.ErrScopeMismatch
	}
	return nil
}

type State string

const Created State = "CREATED"
const Opening State = "OPENING"
const Authenticated State = "AUTHENTICATED"
const Running State = "RUNNING"
const Completed State = "COMPLETED"
const Aborted State = "ABORTED"
const Unknown State = "UNKNOWN"

func (s State) Valid() bool {
	switch s {
	case Created, Opening, Authenticated, Running, Completed, Aborted, Unknown:
		return true
	}
	return false
}
func (s State) Terminal() bool { return s == Completed || s == Aborted || s == Unknown }
func (s State) CanTransitionTo(next State) bool {
	if !s.Valid() || !next.Valid() || s.Terminal() || s == next {
		return false
	}
	if next == Aborted || next == Unknown {
		return true
	}
	switch s {
	case Created:
		return next == Opening
	case Opening:
		return next == Authenticated
	case Authenticated:
		return next == Running
	case Running:
		return next == Completed
	}
	return false
}

type Failure string

const NoFailure Failure = ""
const AuthorizationRejected Failure = "AUTHORIZATION_REJECTED"
const CancelledBeforeRun Failure = "CANCELLED_BEFORE_RUN"
const ExpiredBeforeRun Failure = "EXPIRED_BEFORE_RUN"
const ProtocolAborted Failure = "PROTOCOL_ABORTED"
const DeliveryUnknown Failure = "DELIVERY_UNKNOWN"
const ProtocolUnknown Failure = "PROTOCOL_UNKNOWN"
const ProcessRestarted Failure = "PROCESS_RESTARTED"
const LeaseExpired Failure = "LEASE_EXPIRED"

// No payload, handler, nonce secret, lease token or business ledger lives here.
// OutcomeHash commits trusted protocol/abort evidence, not transport Close/Ack.
// DescriptorHash is computed by the typed persistence codec.
type Record struct {
	Descriptor     Descriptor
	DescriptorHash identity.MessageDigest
	State          State
	Version        core.StateVersion
	UpdatedAt      identity.MessageTime
	Failure        Failure
	OutcomeHash    identity.MessageDigest
}

func (r Record) Validate() error {
	if r.Descriptor.Validate() != nil || r.DescriptorHash == (identity.MessageDigest{}) || !r.State.Valid() || r.Version == 0 || uint64(r.Version) > core.MaxVersion || r.UpdatedAt < r.Descriptor.CreatedAt || r.UpdatedAt > identity.MaxMessageTime {
		return core.ErrInvalidArgument
	}
	if r.State == Created && (r.Version != 1 || r.UpdatedAt != r.Descriptor.CreatedAt) || r.State != Created && r.Version < 2 {
		return core.ErrInvalidArgument
	}
	switch r.State {
	case Completed:
		if r.Failure != NoFailure || r.OutcomeHash == (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
	case Aborted:
		switch r.Failure {
		case AuthorizationRejected, CancelledBeforeRun, ExpiredBeforeRun, ProtocolAborted:
		default:
			return core.ErrInvalidArgument
		}
		if r.OutcomeHash == (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
	case Unknown:
		switch r.Failure {
		case DeliveryUnknown, ProtocolUnknown, ProcessRestarted, LeaseExpired:
		default:
			return core.ErrInvalidArgument
		}
		if r.OutcomeHash != (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
	default:
		if r.Failure != NoFailure || r.OutcomeHash != (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
	}
	if r.State != Unknown && r.State != Aborted && r.UpdatedAt >= r.Descriptor.ExpiresAt {
		return core.ErrInvalidArgument
	}
	if r.Failure == ExpiredBeforeRun && r.UpdatedAt < r.Descriptor.ExpiresAt {
		return core.ErrInvalidArgument
	}
	return nil
}

// A pure expected-CAS check, never a database CAS or proof verifier. Known
// terminal records are immutable; UNKNOWN can only be resolved by a separate
// controlled recovery workflow, not by a timeout or reopening this handler.
func CheckRecordAdvance(old, next Record) error {
	if old.Validate() != nil || next.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if old == next {
		return nil
	}
	if old.Descriptor != next.Descriptor || old.DescriptorHash != next.DescriptorHash {
		return core.ErrImmutableField
	}
	if uint64(old.Version) >= core.MaxVersion || next.Version != old.Version+1 || next.UpdatedAt < old.UpdatedAt || !old.State.CanTransitionTo(next.State) {
		return core.ErrInvalidTransition
	}
	if next.State == Aborted && ((old.State == Running) != (next.Failure == ProtocolAborted)) {
		return core.ErrInvalidTransition
	}
	if next.Failure == ExpiredBeforeRun && next.UpdatedAt < next.Descriptor.ExpiresAt {
		return core.ErrInvalidTransition
	}
	return nil
}
func (r Record) Advance(state State, failure Failure, outcome identity.MessageDigest, at identity.MessageTime) (Record, error) {
	next := r
	next.State, next.Failure, next.OutcomeHash, next.UpdatedAt = state, failure, outcome, at
	next.Version++
	if err := CheckRecordAdvance(r, next); err != nil {
		return Record{}, err
	}
	return next, nil
}

// The first version conservatively serializes all three operations on a
// logical key/wallet, across config versions and Device rotation. Distinct keys
// may run concurrently. The store enforces atomic updates and leases.
func DescriptorsConflict(a, b Descriptor) (bool, error) {
	if a.Validate() != nil || b.Validate() != nil {
		return false, core.ErrInvalidArgument
	}
	if a.Scope.SessionID == b.Scope.SessionID {
		return true, nil
	}
	shared := a.Local.Device.Instance == b.Local.Device.Instance || a.Policy.Device.Instance == b.Policy.Device.Instance || a.Local.Device.Instance == b.Policy.Device.Instance || a.Policy.Device.Instance == b.Local.Device.Instance
	return shared && a.Scope.Environment == b.Scope.Environment && (a.Scope.KeyRef == b.Scope.KeyRef || a.Scope.WalletID == b.Scope.WalletID), nil
}

// The bare record is conservative. Only the repository can verify a separate
// signed disposition and transfer its slot without rewriting UNKNOWN history.
func (r Record) BlocksNewSession() bool {
	return r.Validate() != nil || r.State != Completed && r.State != Aborted
}
func CheckConcurrency(existing Record, incoming Descriptor) error {
	if existing.Validate() != nil || incoming.Validate() != nil {
		return core.ErrInvalidArgument
	}
	// An exact retry must query its original record, never insert a second one.
	if existing.Descriptor.Scope.SessionID == incoming.Scope.SessionID {
		return core.ErrAlreadyExists
	}
	conflict, err := DescriptorsConflict(existing.Descriptor, incoming)
	if err != nil {
		return err
	}
	if conflict && existing.BlocksNewSession() {
		return core.ErrAlreadyExists
	}
	return nil
}
