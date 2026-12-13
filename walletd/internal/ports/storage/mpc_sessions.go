package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

type LeasedSession struct {
	RunningSinceMS int64
	Record         m.Record
	Until          identity.MessageTime
}

// Public observations of THIS node. A session outcome alone never establishes
// wallet activation, absence of a candidate, or permission to run Keygen again.
type KeygenReportScope struct {
	WalletID    core.WalletID
	BindingHash identity.MessageDigest
}

type KeygenEvent struct {
	Kind           string               `json:"kind"`
	SuccessorID    string               `json:"successor_id,omitempty"`
	GrantHash      string               `json:"grant_hash,omitempty"`
	ProposalHash   string               `json:"proposal_hash,omitempty"`
	Cursor         uint64               `json:"cursor"`
	WalletID       core.WalletID        `json:"wallet_id"`
	KeyRef         string               `json:"key_ref"`
	CreationID     string               `json:"creation_id"`
	SessionID      string               `json:"session_id"`
	DescriptorHash string               `json:"descriptor_hash"`
	Version        core.StateVersion    `json:"session_version"`
	State          m.State              `json:"session_state"`
	Failure        m.Failure            `json:"failure,omitempty"`
	OutcomeHash    string               `json:"outcome_hash,omitempty"`
	UpdatedAt      identity.MessageTime `json:"updated_at"`
	StartAllocated bool                 `json:"start_allocated"`
}

// Bounded so the signed, encoded page also fits in a replay Operation result.
const KeygenEventPage = 8

type KeygenRetirement struct {
	Nomination    peering.KeygenNomination
	Local, Policy identity.SignedPeerEnvelope
}

type KeygenRetryGrant struct {
	PreviousID, NextID, IntentHash, PairingID string
	OwnerProof                                identity.SignedOwnerCommand
	LocalReceipt, PolicyReceipt               identity.SignedPeerEnvelope
	ValidFrom, ValidUntil                     identity.MessageTime
}

// A lease deadline bounds execution, never ownership of a busy key. No API
// deletes session IDs, renews unknown executions or accepts opaque payloads.
type MPCSessionStore interface {
	CloseFromPolicy(context.Context, core.WalletRef, string, string) error
	ResolveDeliveredSign(context.Context, core.WalletRef, string, string) error
	Create(context.Context, m.Descriptor, identity.MessageTime) (LeasedSession, error)
	Get(context.Context, string) (LeasedSession, error)
	CompareAndSet(context.Context, m.Record, m.Record) error
	// Consume returns true only for the first verified header. The caller
	// authenticates before calling and may publish only after commit.
	Consume(context.Context, m.Header, identity.MessageTime) (bool, error)
	Interrupt(context.Context, identity.MessageTime) error
	Fence(context.Context, string, m.Descriptor, identity.MessageTime) (m.Record, error)
	CheckFence(context.Context, string, m.Control) error
	Transfer(context.Context, string, m.Descriptor, identity.SignedPeerEnvelope, identity.SignedPeerEnvelope) (LeasedSession, error)
	LatestKeygen(context.Context, KeygenReportScope, string) (KeygenEvent, error)
	KeygenEvents(context.Context, KeygenReportScope, uint64) ([]KeygenEvent, error)
	VerifyCurrentRetry(context.Context, m.Descriptor, identity.MessageTime) error
	KeygenRetry(context.Context, string) (KeygenRetryGrant, error)
	PublishKeygenRetirement(context.Context, m.Record, KeygenRetirement, identity.MessageTime) error
	ClaimKeygenRetry(context.Context, m.Record, KeygenRetryGrant) error
	// PutCommitment records a sealed signature reference. The signature bytes
	// themselves never enter this store.
	PutRecoveredCommitment(context.Context, signing.SignatureCommitment) error
	PutCommitment(context.Context, signing.SignatureCommitment) error
	Commitment(context.Context, core.WalletRef, string) (signing.SignatureCommitment, error)
}
