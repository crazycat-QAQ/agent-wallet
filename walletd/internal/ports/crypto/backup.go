package crypto

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// AAD binds the authenticated backup header and SHA-256 of the ciphertext.
// The codec supplies fresh salt and wrap nonce for the interoperable raw32 profile.
type BackupWrapContext struct {
	Environment string
	InstanceID  core.InstanceID
	Role        core.NodeRole
	WalletID    core.WalletID
	KeyRef      string
	CreationID  core.OperationID
	SessionID   string
	ConfigID    [32]byte
	AAD         []byte
	Salt        [32]byte
	Nonce       [24]byte
}
type BackupKeyProtector interface {
	Ref() wallet.BackupProtection
	Wrap(context.Context, BackupWrapContext, secret.SecretBytes) ([]byte, error)
	Unwrap(context.Context, BackupWrapContext, []byte) (secret.SecretBytes, error)
	Close()
}
type BackupKeyRegistry interface {
	Supports(wallet.BackupProtection) bool
	// Open authenticates the approved reference and borrows the delivery credential.
	// The returned capability owns its copy and is released when the lease ends.
	Open(context.Context, wallet.BackupProtection, secret.SecretBytes) (BackupKeyProtector, error)
}
