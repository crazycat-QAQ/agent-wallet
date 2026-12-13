package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

// NonceAccount is the unique local ledger key. WalletID is deliberately absent:
// changing a wallet must not create a second counter for the same chain/address.
type NonceAccount struct {
	InstanceID  core.InstanceID
	Environment string
	Chain       chain.Ref
	Address     Address
}

func (a NonceAccount) Validate() error {
	if !a.InstanceID.Valid() || !core.ValidToken(a.Environment, core.MaxEnvironmentBytes) || ValidateChain(a.Chain) != nil || a.Address.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type NonceLeaseRef struct {
	Wallet    core.WalletRef
	RequestID string
}

func (r NonceLeaseRef) Validate() error {
	if r.Wallet.Validate() != nil || !core.ValidToken(r.RequestID, core.MaxIdentifierBytes) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Next may equal MaxUint64 as an exhausted sentinel. Version zero is a scoped
// empty ledger; an allocated cursor never moves backward or frees old numbers.
type NonceCursor struct {
	Account     NonceAccount
	Next        uint64
	Version     core.StateVersion
	Outstanding uint64
}

func (c NonceCursor) Validate() error {
	if c.Account.Validate() != nil || uint64(c.Version) > core.MaxVersion || c.Outstanding > core.MaxVersion || c.Version == 0 && (c.Next != 0 || c.Outstanding != 0) {
		return core.ErrInvalidArgument
	}
	return nil
}

const NonceAllocated = "ALLOCATED"

// NonceLease is an immutable allocation, not a TTL-based permission to sign.
// RequestHash binds the authenticated use case's complete immutable request.
// No expiry/release/reuse method exists; finalized evidence handling is later.
type NonceLease struct {
	Ref            NonceLeaseRef
	Account        NonceAccount
	AddressID      string
	PlanVersion    uint32
	RequestHash    [32]byte
	Nonce          Nonce
	State          string
	Version        core.StateVersion
	ObservedBlock  BlockReference
	ConfirmedNonce uint64
	PendingNonce   uint64
	ObservedAt     time.Time
	CreatedAt      time.Time
	Generation     core.StateVersion
}

func (l NonceLease) Validate() error {
	if l.Ref.Validate() != nil || l.Account.Validate() != nil || l.Ref.Wallet.InstanceID != l.Account.InstanceID || !core.ValidToken(l.AddressID, core.MaxIdentifierBytes) || l.PlanVersion != PlanVersion || l.RequestHash == [32]byte{} || l.Nonce.Validate() != nil || l.State != NonceAllocated || l.Version != 1 || l.Generation == 0 || uint64(l.Generation) > core.MaxVersion || l.ObservedBlock.Hash == [32]byte{} || l.PendingNonce < l.ConfirmedNonce || !core.ValidTime(l.ObservedAt) || !core.ValidTime(l.CreatedAt) || l.CreatedAt.Before(l.ObservedAt) {
		return core.ErrInvalidArgument
	}
	n, _ := l.Nonce.Uint64()
	if n < l.ConfirmedNonce || n < l.PendingNonce {
		return core.ErrInvalidArgument
	}
	return nil
}

// AllocateNonce performs exact uint64 arithmetic; nonce MaxUint64 is forbidden
// by the existing EIP-2681 Plan type. RPC observations can only raise the floor.
func AllocateNonce(c NonceCursor, confirmed, pending uint64) (Nonce, error) {
	if c.Validate() != nil || pending < confirmed || uint64(c.Version) >= core.MaxVersion {
		return Nonce{}, core.ErrInvalidArgument
	}
	next := max(c.Next, confirmed, pending)
	if next == ^uint64(0) {
		return Nonce{}, core.ErrInvalidTransition
	}
	return NewNonce(next)
}
