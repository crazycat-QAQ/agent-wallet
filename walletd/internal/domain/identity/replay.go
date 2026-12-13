package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"time"
)

// ReplayProof is copied exclusively from a verified signed message. Owner and
// Recovery share one instance command chain; Agent/Device use session counters.
// Time and identity remain bound by PrincipalContext, never separate claims.
type ReplayProof struct {
	MessageID           string
	SessionID           string
	Sequence            uint64
	PreviousCommandHash MessageDigest
}

func (p ReplayProof) Validate(kind PrincipalType) error {
	if !domaincore.ValidToken(p.MessageID, domaincore.MaxIdentifierBytes) || !messageCounter(p.Sequence) {
		return domaincore.ErrInvalidArgument
	}
	switch kind {
	case PrincipalOwner:
		if p.SessionID != "" || (p.Sequence == 1) != (p.PreviousCommandHash == (MessageDigest{})) {
			return domaincore.ErrInvalidArgument
		}
	case PrincipalAgent, PrincipalDevice:
		if !domaincore.ValidToken(p.SessionID, domaincore.MaxIdentifierBytes) || p.PreviousCommandHash != (MessageDigest{}) {
			return domaincore.ErrInvalidArgument
		}
	default:
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Agent IDs are wallet-scoped. Owner/Device message IDs span all target wallets
// and sessions within their credential generation. No expiry-based deletion is
// offered: retaining the history also preserves session high-water marks.
type ReplaySubject struct {
	InstanceID        domaincore.InstanceID
	WalletID          domaincore.WalletID
	Kind              PrincipalType
	PrincipalID       string
	CredentialVersion CredentialVersion
}

func (s ReplaySubject) Validate() error {
	if !s.InstanceID.Valid() || !s.Kind.Valid() || !domaincore.ValidToken(s.PrincipalID, domaincore.MaxIdentifierBytes) || !messageCounter(uint64(s.CredentialVersion)) {
		return domaincore.ErrInvalidArgument
	}
	if s.Kind == PrincipalAgent {
		if !s.WalletID.Valid() {
			return domaincore.ErrInvalidArgument
		}
	} else if s.WalletID != "" || s.Kind == PrincipalOwner && s.PrincipalID != string(s.InstanceID) {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

type ReplayRef struct {
	Subject   ReplaySubject
	MessageID string
}

func (r ReplayRef) Validate() error {
	if err := r.Subject.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(r.MessageID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable receipt linking a consumed proof to its exact persisted idempotent
// operation. No signature bytes, business body, private key or response is stored.
type ReplayRecord struct {
	Subject                ReplaySubject
	Proof                  ReplayProof
	Domain                 MessageDomain
	Idempotency            storagemodel.IdempotencyRef
	RequestID              string
	RequestHash            MessageDigest
	SigningHash, ProofHash MessageDigest
	OperationID            domaincore.OperationID
	IssuedAt, Expiry       MessageTime
	CreatedAt              time.Time
}

func (r ReplayRecord) Ref() ReplayRef {
	return ReplayRef{Subject: r.Subject, MessageID: r.Proof.MessageID}
}

func (r ReplayRecord) Validate() error {
	if err := r.Subject.Validate(); err != nil {
		return err
	}
	if err := r.Proof.Validate(r.Subject.Kind); err != nil {
		return err
	}
	if err := r.Idempotency.Validate(); err != nil {
		return err
	}
	if r.Idempotency.Kind != domaincore.OperationAuthenticatedRequest || r.Idempotency.Scope.InstanceID != r.Subject.InstanceID ||
		r.Subject.Kind == PrincipalAgent && r.Subject.WalletID != r.Idempotency.Scope.WalletID ||
		!domaincore.ValidToken(r.RequestID, domaincore.MaxIdentifierBytes) || !r.OperationID.Valid() || !domaincore.ValidTime(r.CreatedAt) ||
		!messageWindow(r.IssuedAt, r.Expiry) || r.RequestHash == (MessageDigest{}) || r.SigningHash == (MessageDigest{}) || r.ProofHash == (MessageDigest{}) {
		return domaincore.ErrInvalidArgument
	}
	if !(r.Subject.Kind == PrincipalAgent && r.Domain == DomainAgentRequest ||
		r.Subject.Kind == PrincipalDevice && r.Domain == DomainPeerEnvelope ||
		r.Subject.Kind == PrincipalOwner && (r.Domain == DomainOwnerCommand || r.Domain == DomainRecoveryCommand)) {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

type CommandChainHead struct {
	InstanceID        domaincore.InstanceID
	CredentialVersion CredentialVersion
	Sequence          uint64
	CommandHash       MessageDigest
	domaincore.RecordVersion
}

func (h CommandChainHead) Validate() error {
	if !h.InstanceID.Valid() || !messageCounter(uint64(h.CredentialVersion)) || !messageCounter(h.Sequence) || h.CommandHash == (MessageDigest{}) {
		return domaincore.ErrInvalidArgument
	}
	return h.RecordVersion.Validate()
}

// ReplayExecution is supplied by a trusted typed handler AFTER decoding and
// hashing its actual business body and selecting the expected BodyType. It does
// not grant API authorization or permit client-selected callbacks/operation IDs.
type ReplayExecution struct {
	OperationID domaincore.OperationID
	BodyType    BodyType
	BodyHash    MessageDigest
}

type ReplayResult struct {
	Operation storagemodel.OperationRecord
	Replayed  bool // Original result reused; the effect was not called.
}
