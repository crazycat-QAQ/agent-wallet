package auth

import (
	"context"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Consume records the Owner operation after password verification and returns
// true only for first execution. Check revalidates the live Config and binding.
type MPCUnlockGrant struct {
	Recovery    bool
	Ref         core.WalletRef
	ConfigID    [32]byte
	ProofHash   identity.MessageDigest
	Duration    time.Duration
	IssueBefore time.Time
	Consume     func(context.Context) (bool, error)
	Check       func(context.Context, storage.TxPorts) error
}
type MPCWalletUnlocker interface {
	UnlockMPCWallet(context.Context, MPCUnlockGrant, secret.SecretBytes) (secret.LockStatus, error)
}
