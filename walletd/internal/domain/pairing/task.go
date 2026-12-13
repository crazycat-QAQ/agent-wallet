package pairing

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const TaskDomain = "agent-wallet/owner-wallet-task/v1"
const TaskBodyType identity.BodyType = "wallet.task.v1"

type TaskKind string

const (
	WalletCreate TaskKind = "WALLET_CREATE"
	WalletBind   TaskKind = "WALLET_BIND"
	KeygenOnly   TaskKind = "KEYGEN"
)

// Pair is the exact initial pairing declaration, including its original time
// window when referencing an existing pair. The task has its own validity.
type OwnerTask struct {
	Destinations        core.BackupDestinations
	Deliveries          TaskDeliveries
	Protection          TaskProtection
	ID                  core.OperationID
	Kind                TaskKind
	EstablishPair       bool
	RetryOpening        bool
	Pair                Authorization
	Wallet              WalletPeerBinding
	IssuedAt, ExpiresAt identity.MessageTime
}

func (t OwnerTask) Validate() error {
	if !t.Destinations.Valid() || t.Kind == WalletBind && t.Destinations != (core.BackupDestinations{}) {
		return core.ErrInvalidArgument
	}
	if t.Sealed() {
		if !t.Deliveries.valid() || t.Protection != (TaskProtection{}) {
			return core.ErrInvalidArgument
		}
	} else if t.Protected() && !t.Protection.valid() {
		return core.ErrInvalidArgument
	}
	if t.Kind == WalletBind && t.Protected() {
		return core.ErrInvalidArgument
	}
	if !t.ID.Valid() || t.Pair.Validate() != nil || t.Wallet.Validate() != nil ||
		t.Pair.Environment != t.Wallet.Environment || t.Pair.Devices != t.Wallet.Devices ||
		!window(t.IssuedAt, t.ExpiresAt) || uint64(t.ExpiresAt-t.IssuedAt) > MaxPairingLifetimeMillis ||
		t.IssuedAt < t.Wallet.IssuedAt || t.ExpiresAt > t.Wallet.ExpiresAt {
		return core.ErrInvalidArgument
	}
	if t.EstablishPair && (t.IssuedAt < t.Pair.IssuedAt || t.ExpiresAt > t.Pair.ExpiresAt) {
		return core.ErrScopeMismatch
	}
	switch t.Kind {
	case WalletBind, WalletCreate:
		if t.Wallet.Version != 1 || t.Kind == WalletBind && t.RetryOpening {
			return core.ErrInvalidArgument
		}
	case KeygenOnly:
		if t.EstablishPair {
			return core.ErrScopeMismatch
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type SignedTask struct {
	Task  OwnerTask
	Proof identity.SignedOwnerCommand
}

// A bilateral grant has a dedicated body type and replay namespace. Both
// audiences are in the signed body; other instance commands stay single-target.
func (q SignedTask) CheckProofScope(hash identity.MessageDigest) error {
	t, m := q.Task, q.Proof.Message
	if t.Validate() != nil || q.Proof.Validate() != nil || hash == (identity.MessageDigest{}) ||
		m.Header.BodyType != t.BodyType() || m.Header.BodyHash != hash || m.Header.Environment != t.Pair.Environment ||
		m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: t.Pair.Devices.Local.Instance}) ||
		m.Request.RequestID != string(t.ID) || m.Request.IdempotencyKey != string(t.ID) || m.MessageID != string(t.ID) ||
		m.CommandSequence != 1 || m.IssuedAt != t.IssuedAt || m.Expiry != t.ExpiresAt {
		return core.ErrScopeMismatch
	}
	return nil
}

type TaskPhase string

const (
	TaskAuthorized      TaskPhase = "AUTHORIZED"
	TaskPeerConfirmed   TaskPhase = "PEER_CONFIRMED"
	TaskWalletConfirmed TaskPhase = "WALLET_CONFIRMED"
)

func (p TaskPhase) Next(next TaskPhase) bool {
	return p == TaskAuthorized && next == TaskPeerConfirmed || p == TaskPeerConfirmed && next == TaskWalletConfirmed
}

type TaskRenewal struct {
	PreviousGrant, SigningHash identity.MessageDigest
	PreviousID, NextID         string
	From, Until                identity.MessageTime
	Generation                 uint64
}
type TaskRecord struct {
	ProofHash identity.MessageDigest
	Renewal   *TaskRenewal
	// Effective expiry may come from a separately approved, durable retry grant.
	ValidUntil identity.MessageTime
	SignedTask
	Phase     TaskPhase
	SessionID string
}
