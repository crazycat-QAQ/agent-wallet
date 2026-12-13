package evm

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

type NonceSlotState string

const (
	NonceReserved  NonceSlotState = "RESERVED"
	NonceReusable  NonceSlotState = "REUSABLE"
	NonceFinalized NonceSlotState = "FINALIZED"
)

// Slot identity excludes wallet IDs. Lease is the most recent assignment; when
// reusable it remains as history, not an active permission for that request.
type NonceSlot struct {
	Account    NonceAccount
	Nonce      Nonce
	State      NonceSlotState
	Lease      NonceLeaseRef
	Generation core.StateVersion
	Version    core.StateVersion
}

func (s NonceSlot) Validate() error {
	if s.Account.Validate() != nil || s.Nonce.Validate() != nil || s.Lease.Validate() != nil || s.Lease.Wallet.InstanceID != s.Account.InstanceID || s.State != NonceReserved && s.State != NonceReusable && s.State != NonceFinalized || s.Generation == 0 || uint64(s.Generation) > core.MaxVersion || s.Version == 0 || uint64(s.Version) > core.MaxVersion || s.Version < s.Generation {
		return core.ErrInvalidArgument
	}
	return nil
}

// ReleaseCheckpoint is the bounded receipt of authenticated atomic pre-sign
// abort. This model alone does not authorize cancellation or release.
type NonceReleaseCheckpoint struct {
	Lease      NonceLeaseRef
	Generation core.StateVersion
	JobVersion core.StateVersion
	Operation  core.OperationRef
	ProofHash  [32]byte
	ReleasedAt time.Time
}

func (c NonceReleaseCheckpoint) Validate() error {
	if c.Lease.Validate() != nil || c.Generation == 0 || uint64(c.Generation) > core.MaxVersion || c.JobVersion < 3 || uint64(c.JobVersion) > core.MaxVersion || c.Operation.Validate() != nil || c.Operation.Scope.InstanceID != c.Lease.Wallet.InstanceID || c.Operation.Scope.WalletID != c.Lease.Wallet.WalletID || c.ProofHash == [32]byte{} || !core.ValidTime(c.ReleasedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Selection is a CAS snapshot, not a reservation. A reusable slot is selected
// only after storage has checked its release checkpoint and invalidated Job.
type NonceSelection struct {
	Cursor     NonceCursor
	Nonce      Nonce
	Generation core.StateVersion
	Reuse      bool
	Slot       NonceSlot
}

func SelectNonce(c NonceCursor, confirmed, pending uint64, reusable *NonceSlot) (NonceSelection, error) {
	if c.Validate() != nil || pending < confirmed || uint64(c.Version) >= core.MaxVersion {
		return NonceSelection{}, core.ErrInvalidArgument
	}
	if reusable != nil {
		s := *reusable
		n, e := s.Nonce.Uint64()
		if e != nil || s.Validate() != nil || s.Account != c.Account || s.State != NonceReusable || n >= c.Next || c.Version == 0 {
			return NonceSelection{}, core.ErrInvalidArgument
		}
		if n < confirmed {
			return NonceSelection{}, core.ErrInvalidTransition
		}
		// A local free slot conflicting with pending activity must be reconciled,
		// not skipped in favour of an ever-higher nonce or overwritten blindly.
		if n < pending {
			return NonceSelection{}, core.ErrVersionConflict
		}
		if uint64(s.Generation) >= core.MaxVersion || uint64(s.Version) >= core.MaxVersion {
			return NonceSelection{}, core.ErrInvalidTransition
		}
		return NonceSelection{Cursor: c, Nonce: s.Nonce, Generation: s.Generation + 1, Reuse: true, Slot: s}, nil
	}
	n, e := AllocateNonce(c, confirmed, pending)
	if e != nil {
		return NonceSelection{}, e
	}
	return NonceSelection{Cursor: c, Nonce: n, Generation: 1}, nil
}
