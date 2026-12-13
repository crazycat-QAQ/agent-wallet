package core

import (
	"time"
)

// These data contracts support storage ports without infrastructure types.
type InstanceID string

type WalletID string

type OperationID string

type StateVersion uint64

type InstanceState string

type WalletState string

type OperationState string

type WalletMode string

type OperationKind string

// RecordVersion is storage concurrency metadata, not a protocol or key version.
// New records start at version 1. Updates preserve CreatedAt and advance Version
// exactly once. Times are UTC and supplied by the application, not a SQL default.
type RecordVersion struct {
	Version   StateVersion
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WalletRef always identifies a wallet within an instance.
type WalletRef struct {
	InstanceID InstanceID
	WalletID   WalletID
}

// OperationScope is explicit even for instance-level operations, where WalletID
// is empty. Empty WalletID means instance-level only, never all wallets.
type OperationScope struct {
	InstanceID InstanceID
	WalletID   WalletID
}

type OperationRef struct {
	Scope       OperationScope
	OperationID OperationID
}
