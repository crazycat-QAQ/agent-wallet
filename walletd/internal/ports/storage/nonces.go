package storage

import (
	"context"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Nonces is an EVM account resource, not a generic chain requirement. All writes
// join the caller's UOW: Prepare must commit Job/Plan/Lease/Event together.
// Success here is provisional. No method signs, frees or recycles a nonce.
type NonceRepository interface {
	Get(context.Context, evm.NonceLeaseRef) (evm.NonceLease, error)
	Cursor(context.Context, evm.NonceAccount) (evm.NonceCursor, error)
	Slot(context.Context, evm.NonceAccount, evm.Nonce) (evm.NonceSlot, error)
	Select(context.Context, evm.NonceAccount, uint64, uint64) (evm.NonceSelection, error)
	// Create checks actual address ownership, full expected cursor, unique request
	// and account/nonce. Chain advancement does not release historic allocations.
	Create(context.Context, evm.NonceCursor, evm.NonceLease) error
}
