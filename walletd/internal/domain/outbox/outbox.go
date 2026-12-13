package outbox

import (
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"
)

type DestinationKind string

const CLI DestinationKind = "CLI"
const Webhook DestinationKind = "WEBHOOK"
const Mirror DestinationKind = "MIRROR"

type Destination struct {
	ID   string
	Kind DestinationKind
}

func (d Destination) Validate() error {
	if !core.ValidToken(d.ID, core.MaxIdentifierBytes) || d.Kind != CLI && d.Kind != Webhook && d.Kind != Mirror {
		return core.ErrInvalidArgument
	}
	return nil
}

type Ref struct {
	Chain       audit.Chain
	EventID     string
	Destination Destination
}

func (r Ref) Validate() error {
	if r.Chain.Validate() != nil || !core.ValidToken(r.EventID, core.MaxIdentifierBytes) || r.Destination.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type State string

const Ready State = "READY"
const Claimed State = "CLAIMED"
const Delivered State = "DELIVERED"

type RetryReason string

const TemporaryFailure RetryReason = "TEMPORARY_FAILURE"
const DestinationUnavailable RetryReason = "DESTINATION_UNAVAILABLE"
const DeliveryRejected RetryReason = "DELIVERY_REJECTED"

func (r RetryReason) Valid() bool {
	return r == TemporaryFailure || r == DestinationUnavailable || r == DeliveryRejected
}

type Item struct {
	Ref        Ref
	EventHash  audit.Hash
	State      State
	Version    core.StateVersion
	Generation core.StateVersion
	WorkerID   string
	LeaseUntil time.Time
	NextAt     time.Time
	Reason     RetryReason
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func (i Item) Validate() error {
	if i.Ref.Validate() != nil || i.EventHash == (audit.Hash{}) || i.Version == 0 || uint64(i.Version) > core.MaxVersion || uint64(i.Generation) > core.MaxVersion || i.Generation > i.Version || !core.ValidTime(i.NextAt) || !core.ValidTime(i.CreatedAt) || !core.ValidTime(i.UpdatedAt) || i.UpdatedAt.Before(i.CreatedAt) {
		return core.ErrInvalidArgument
	}
	if i.Generation == 0 {
		if i.State != Ready || i.WorkerID != "" || !i.LeaseUntil.IsZero() || i.Reason != "" {
			return core.ErrInvalidArgument
		}
	} else if !core.ValidToken(i.WorkerID, core.MaxIdentifierBytes) || !core.ValidTime(i.LeaseUntil) {
		return core.ErrInvalidArgument
	}
	switch i.State {
	case Ready:
		if i.Generation > 0 && !i.Reason.Valid() {
			return core.ErrInvalidArgument
		}
	case Claimed, Delivered:
		if i.Generation == 0 || i.Reason != "" {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type Claim struct {
	Ref        Ref
	WorkerID   string
	Generation core.StateVersion
	Version    core.StateVersion
	LeaseUntil time.Time
}

func (i Item) Claim() Claim { return Claim{i.Ref, i.WorkerID, i.Generation, i.Version, i.LeaseUntil} }
func (c Claim) Validate() error {
	if c.Ref.Validate() != nil || !core.ValidToken(c.WorkerID, core.MaxIdentifierBytes) || c.Generation == 0 || c.Version == 0 || uint64(c.Version) >= core.MaxVersion || uint64(c.Generation) > core.MaxVersion || !core.ValidTime(c.LeaseUntil) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Envelope carries the original signed public fact. The authenticated peer
// binds the distinct audit key to its device and current wallet binding.
type Envelope struct {
	Signed   audit.SignedEvent
	AuditKey identity.IdentityPublicKey
}

const PeerAudit = "peer-audit"
