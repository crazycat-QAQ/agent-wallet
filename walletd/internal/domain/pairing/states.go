package pairing

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type SessionState string

const Created SessionState = "CREATED"
const Authorized SessionState = "AUTHORIZED"
const Connecting SessionState = "CONNECTING"
const Committing SessionState = "COMMITTING"
const Active SessionState = "ACTIVE"
const Failed SessionState = "FAILED"
const Expired SessionState = "EXPIRED"

func (s SessionState) Valid() bool {
	switch s {
	case Created, Authorized, Connecting, Committing, Active, Failed, Expired:
		return true
	}
	return false
}
func (s SessionState) CanTransitionTo(next SessionState) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	switch s {
	case Created:
		return next == Authorized || next == Failed || next == Expired
	case Authorized:
		return next == Connecting || next == Failed || next == Expired
	case Connecting:
		return next == Committing || next == Failed || next == Expired
	case Committing:
		return next == Active // unknown commit must recover this session
	}
	return false
}

type Session struct {
	Authorization     Authorization // expected public body, not an authenticated proof
	AuthorizationHash identity.MessageDigest
	State             SessionState
	Version           core.StateVersion
	Attempts          uint64
	UpdatedAt         identity.MessageTime
}

func (s Session) Validate() error {
	if s.Authorization.Validate() != nil || !s.State.Valid() || s.Version == 0 || uint64(s.Version) > core.MaxVersion || s.Attempts > MaxPairingAttempts || s.UpdatedAt < s.Authorization.IssuedAt || s.UpdatedAt > identity.MaxMessageTime {
		return core.ErrInvalidArgument
	}
	if s.State == Created && s.AuthorizationHash != (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	if (s.State == Authorized || s.State == Connecting || s.State == Committing || s.State == Active) && s.AuthorizationHash == (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	if s.Attempts == MaxPairingAttempts && s.State != Failed && s.State != Expired {
		return core.ErrInvalidArgument
	}
	if s.State == Expired && s.UpdatedAt < s.Authorization.ExpiresAt {
		return core.ErrInvalidArgument
	}
	if s.State != Expired && s.State != Failed && s.State != Active && s.UpdatedAt >= s.Authorization.ExpiresAt {
		return core.ErrInvalidArgument
	}
	return nil
}

// CheckSessionAdvance checks one versioned structural update. Real clock,
// owner proof, replay consumption and storage CAS remain application work.
func CheckSessionAdvance(old, next Session) error {
	if old.Validate() != nil || next.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if old == next {
		return nil
	}
	if uint64(old.Version) >= core.MaxVersion || next.Version != old.Version+1 || old.Authorization != next.Authorization || !old.State.CanTransitionTo(next.State) || next.UpdatedAt < old.UpdatedAt || next.Attempts < old.Attempts || next.Attempts > old.Attempts+1 {
		return core.ErrInvalidTransition
	}
	if old.AuthorizationHash != (identity.MessageDigest{}) && next.AuthorizationHash != old.AuthorizationHash {
		return core.ErrScopeMismatch
	}
	if old.State == Committing || old.State == Active || old.State == Failed || old.State == Expired {
		if next.Attempts != old.Attempts || next.State == old.State {
			return core.ErrInvalidTransition
		}
	}
	return nil
}

type BindingState string

const BindingPending BindingState = "PENDING"
const BindingActive BindingState = "ACTIVE"
const BindingSuspended BindingState = "SUSPENDED"
const BindingRevoked BindingState = "REVOKED"
const BindingConflict BindingState = "CONFLICT"

func (s BindingState) Valid() bool {
	switch s {
	case BindingPending, BindingActive, BindingSuspended, BindingRevoked, BindingConflict:
		return true
	}
	return false
}
func (s BindingState) CanTransitionTo(next BindingState) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	switch s {
	case BindingPending:
		return next == BindingActive || next == BindingRevoked || next == BindingConflict
	case BindingActive:
		return next == BindingSuspended || next == BindingRevoked || next == BindingConflict
	case BindingSuspended:
		return next == BindingActive || next == BindingRevoked || next == BindingConflict
	case BindingConflict:
		return next == BindingRevoked
	}
	return false
}

// Heads are trusted storage snapshots, never client-provided rollback hints.
type InstanceHead struct {
	Environment   string
	Local, Policy core.InstanceID
	Version       core.StateVersion
	Hash          identity.MessageDigest
}
type WalletHead struct {
	Environment string
	WalletID    core.WalletID
	KeyRef      string
	Version     core.StateVersion
	Hash        identity.MessageDigest
}
type VersionTransition string

const Genesis VersionTransition = "genesis"
const Advance VersionTransition = "advance"
const Unchanged VersionTransition = "unchanged"

func checkVersion(v core.StateVersion, h identity.MessageDigest, next core.StateVersion, previous, hash identity.MessageDigest) (VersionTransition, error) {
	if uint64(v) > core.MaxVersion || (v == 0) != (h == identity.MessageDigest{}) || hash == (identity.MessageDigest{}) {
		return "", core.ErrInvalidArgument
	}
	if v == next {
		if h == hash {
			return Unchanged, nil
		}
		return "", core.ErrVersionConflict
	}
	if uint64(v) >= core.MaxVersion || next != v+1 || previous != h || hash == h {
		return "", core.ErrVersionConflict
	}
	if v == 0 {
		return Genesis, nil
	}
	return Advance, nil
}
func CheckInstanceVersion(h InstanceHead, b InstancePeerBinding, hash identity.MessageDigest) (VersionTransition, error) {
	if b.Validate() != nil || !core.ValidToken(h.Environment, core.MaxEnvironmentBytes) || !h.Local.Valid() || !h.Policy.Valid() || h.Local == h.Policy {
		return "", core.ErrInvalidArgument
	}
	if h.Environment != b.Environment || h.Local != b.Devices.Local.Instance || h.Policy != b.Devices.Policy.Instance {
		return "", core.ErrScopeMismatch
	}
	return checkVersion(h.Version, h.Hash, b.Version, b.PreviousHash, hash)
}
func CheckWalletVersion(h WalletHead, b WalletPeerBinding, hash identity.MessageDigest) (VersionTransition, error) {
	if b.Validate() != nil || !core.ValidToken(h.Environment, core.MaxEnvironmentBytes) || !h.WalletID.Valid() || !core.ValidToken(h.KeyRef, core.MaxIdentifierBytes) {
		return "", core.ErrInvalidArgument
	}
	if h.Environment != b.Environment || h.WalletID != b.WalletID || h.KeyRef != b.KeyRef {
		return "", core.ErrScopeMismatch
	}
	return checkVersion(h.Version, h.Hash, b.Version, b.PreviousHash, hash)
}
