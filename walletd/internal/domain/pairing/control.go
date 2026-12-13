package pairing

import (
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const DraftDomain = "agent-wallet/pairing-draft/v1"
const ReadDomain = "agent-wallet/pairing-read/v1"
const CheckpointDomain = "agent-wallet/pairing-checkpoint/v1"
const CheckpointBodyType identity.BodyType = "pairing.checkpoint.v1"
const MaxCheckpoints = 32
const MaxOutstandingSessions = 64

type DraftBody struct {
	Environment     string
	Instance        core.InstanceID
	OperationID     core.OperationID
	Devices         Devices
	LifetimeSeconds uint64
}

func (b DraftBody) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !b.Instance.Valid() || !b.OperationID.Valid() || b.Devices.Validate() != nil || (b.Instance != b.Devices.Local.Instance && b.Instance != b.Devices.Policy.Instance) || b.LifetimeSeconds < 1 || b.LifetimeSeconds > MaxPairingLifetimeMillis/1000 {
		return core.ErrInvalidArgument
	}
	return nil
}

type ReadBody struct {
	Environment string
	Instance    core.InstanceID
	PairingID   string
	OperationID core.OperationID
}

func (b ReadBody) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !b.Instance.Valid() || !validID(b.PairingID) || !b.OperationID.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type DraftRequest struct {
	Body  DraftBody
	Proof identity.SignedOwnerCommand
}
type ReadRequest struct {
	Body  ReadBody
	Proof identity.SignedOwnerCommand
}
type AuthorizationRequest struct {
	Body  Authorization
	Proof identity.SignedOwnerCommand
}

type CheckpointKind string

const DraftCreated CheckpointKind = "DRAFT_CREATED"
const OwnerAuthorized CheckpointKind = "OWNER_AUTHORIZED"
const AttemptRejected CheckpointKind = "ATTEMPT_REJECTED"
const SessionExpired CheckpointKind = "SESSION_EXPIRED"

type Rejection string

const NoRejection Rejection = "NONE"
const AuthorizationMismatch Rejection = "AUTHORIZATION_MISMATCH"
const AuthorizationExpired Rejection = "AUTHORIZATION_EXPIRED"

// A device-signed, instance-scoped audit checkpoint. No fake wallet is created.
type Checkpoint struct {
	Instance       core.InstanceID
	Session        Session
	PreviousHash   identity.MessageDigest
	RequestHash    identity.MessageDigest
	OwnerProofHash identity.MessageDigest
	Kind           CheckpointKind
	Rejection      Rejection
}

func (c Checkpoint) Validate() error {
	s := c.Session
	if !c.Instance.Valid() || s.Validate() != nil || (c.Instance != s.Authorization.Devices.Local.Instance && c.Instance != s.Authorization.Devices.Policy.Instance) || uint64(s.Version) > MaxCheckpoints || (s.Version == 1) != (c.PreviousHash == identity.MessageDigest{}) || c.RequestHash == (identity.MessageDigest{}) || c.OwnerProofHash == (identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	switch c.Kind {
	case DraftCreated:
		if s.Version != 1 || s.State != Created || s.Attempts != 0 || c.Rejection != NoRejection {
			return core.ErrInvalidArgument
		}
	case OwnerAuthorized:
		if s.State != Authorized || c.Rejection != NoRejection {
			return core.ErrInvalidArgument
		}
	case AttemptRejected:
		if s.Attempts == 0 || (s.State != Created && s.State != Failed) || c.Rejection != AuthorizationMismatch {
			return core.ErrInvalidArgument
		}
	case SessionExpired:
		if s.State != Expired || c.Rejection != AuthorizationExpired {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type Event struct {
	Checkpoint  Checkpoint
	DeviceProof identity.SignedPeerEnvelope
	OwnerProof  identity.SignedOwnerCommand
	RequestBody []byte
}

func (e Event) Clone() Event { e.RequestBody = append([]byte(nil), e.RequestBody...); return e }

type Record struct {
	Instance core.InstanceID
	Creation core.OperationID
	Event    Event
	Hash     identity.MessageDigest
}
type Head struct {
	Instance  core.InstanceID
	PairingID string
	Version   core.StateVersion
	Hash      identity.MessageDigest
}

func (h Head) Validate() error {
	if !h.Instance.Valid() || !validID(h.PairingID) || uint64(h.Version) > MaxCheckpoints || (h.Version == 0) != (h.Hash == identity.MessageDigest{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

func (r Record) Clone() Record { r.Event = r.Event.Clone(); return r }

// Digest binds the complete canonical signed checkpoint envelope. Decoding and
// signature verification must precede using it as committed evidence.
func CheckpointDigest(raw []byte) (identity.MessageDigest, error) {
	if len(raw) == 0 || len(raw) > 16384 {
		return identity.MessageDigest{}, core.ErrInvalidArgument
	}
	return identity.MessageDigest(sha256.Sum256(append([]byte("agent-wallet/pairing-checkpoint-proof/v1\x00"), raw...))), nil
}

type View struct {
	PairingID         string            `json:"pairing_id"`
	State             SessionState      `json:"state"`
	Version           core.StateVersion `json:"version"`
	Attempts          uint64            `json:"failed_attempts"`
	Expired           bool              `json:"expired"`
	OwnerAuthorized   bool              `json:"owner_authorized"`
	PeerBound         bool              `json:"peer_bound"`
	RecoveryRequired  bool              `json:"recovery_required"`
	BlockedReason     string            `json:"blocked_reason,omitempty"`
	Authorization     []byte            `json:"authorization"`
	AuthorizationHash string            `json:"authorization_hash"`
}

func CheckCheckpointAdvance(old Session, next Checkpoint) error {
	if next.Validate() != nil || old.Validate() != nil || next.Session.Version != old.Version+1 {
		return core.ErrInvalidTransition
	}
	if e := CheckSessionAdvance(old, next.Session); e != nil {
		return e
	}
	s := next.Session
	switch next.Kind {
	case OwnerAuthorized:
		if old.State != Created || s.Attempts != old.Attempts {
			return core.ErrInvalidTransition
		}
	case AttemptRejected:
		if old.State != Created || s.Attempts != old.Attempts+1 {
			return core.ErrInvalidTransition
		}
		expected := Created
		if s.Attempts == MaxPairingAttempts {
			expected = Failed
		}
		if s.State != expected {
			return core.ErrInvalidTransition
		}
	case SessionExpired:
		if old.State != Created && old.State != Authorized || s.Attempts != old.Attempts {
			return core.ErrInvalidTransition
		}
	default:
		return core.ErrInvalidTransition
	}
	return nil
}

type Outcome struct {
	View      View      `json:"pairing"`
	Rejection Rejection `json:"rejection"`
}
type SessionAck struct {
	PairingID string    `json:"pairing_id"`
	Rejection Rejection `json:"rejection"`
}
