package mpc

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type BackupIdentity struct {
	Protection          wm.BackupProtection
	Scope               ConfigScope
	CreationID          core.OperationID
	SessionID           string
	CreatedAt           identity.MessageTime
	ConfigID, ChainHash identity.MessageDigest
	Root                [33]byte
}
type RecoveryCodec interface {
	CheckPackage(BackupIdentity, wm.ConfigBackup) error
	Seal(context.Context, BackupIdentity, secret.SecretBytes, crypto.BackupKeyProtector) (wm.ConfigBackup, error)
	Restore(context.Context, BackupIdentity, wm.ConfigBackup, crypto.BackupKeyProtector) (secret.SecretBytes, error)
}

func (v BackupIdentity) Inventory(encoding uint32, library string) model.Identity {
	s := v.Scope
	return model.Identity{Kind: model.MPC, MPC: model.MPCIdentity{Protocol: s.ProtocolID, Environment: s.Environment, KeyRef: s.KeyRef, Wallet: s.WalletID, LocalInstance: s.LocalInstance, PolicyInstance: s.PolicyInstance, LocalParty: s.LocalParty, PolicyParty: s.PolicyParty, Role: s.Role, Creation: v.CreationID, Session: v.SessionID, CreatedAt: v.CreatedAt, Config: v.ConfigID, Chain: v.ChainHash, Root: v.Root, Protection: v.Protection, Encoding: encoding, Library: library}}
}
