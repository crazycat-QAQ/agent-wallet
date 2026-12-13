package storage

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

type InstanceMetadata struct {
	ID                    domaincore.InstanceID
	NodeRole              domaincore.NodeRole
	Environment           string
	OwnerPublicKeyVersion uint64
	State                 domaincore.InstanceState
	domaincore.RecordVersion
}

// WalletMetadata contains no seed, MPC configuration or encrypted secret blob.
type WalletMetadata struct {
	Ref   domaincore.WalletRef
	Mode  domaincore.WalletMode
	State domaincore.WalletState
	domaincore.RecordVersion
}

// OperationRecord retains the original non-secret result for retries. Result is
// an application-encoded response, not an arbitrary request body or secret store.
// Terminal results are immutable. Result and ErrorCode must never contain keys,
// passwords, secret envelopes or raw signed transactions.
type OperationRecord struct {
	Ref       domaincore.OperationRef
	Kind      domaincore.OperationKind
	State     domaincore.OperationState
	Result    []byte
	ErrorCode domaincore.ErrorCode
	domaincore.RecordVersion
}

// IdempotencyRef isolates keys by instance, optional wallet, authenticated caller
// and operation kind. CallerID must be resolved by the application, not trusted
// merely because a client supplied it. Empty WalletID has OperationScope semantics.
type IdempotencyRef struct {
	Scope    domaincore.OperationScope
	CallerID string
	Kind     domaincore.OperationKind
	Key      string
}

// IdempotencyRecord is immutable and points to the operation holding the result.
// BodyHash is the SHA-256 hash of the canonical request, not the request itself.
// OperationID refers to an operation in Ref.Scope with Ref.Kind.
type IdempotencyRecord struct {
	Ref         IdempotencyRef
	BodyHash    [32]byte
	OperationID domaincore.OperationID
	CreatedAt   time.Time
}

// PageRequest uses an exclusive stable ID cursor ordered lexicographically within
// the query scope. Empty AfterID starts a listing. Limit must be 1..100; adapters
// reject invalid limits. The last returned ID is the next cursor. Separate calls
// do not promise a snapshot unless made in the same transaction.
type PageRequest struct {
	AfterID string
	Limit   uint32
}

type WalletQuery struct {
	InstanceID domaincore.InstanceID
	Page       PageRequest
}

type OperationQuery struct {
	Scope domaincore.OperationScope
	Page  PageRequest
}
