//go:build linux || darwin

package composition

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupserver"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func newBackupServer(ctx context.Context, db *sqlite.Store, keys *keyruntime.KeyRuntime, cfg config.Config, lease secret.InstanceUnlockLease) (*backupserver.Server, error) {
	if cfg.NodeRole != core.RoleBackup || lease.Validate() != nil {
		return nil, core.ErrInstanceSealed
	}
	v, e := keys.InspectIdentity(ctx)
	if e != nil {
		return nil, e
	}
	if v.Device.NodeRole != core.RoleBackup || v.Device.InstanceID != cfg.InstanceID || v.Device.Environment != cfg.Environment {
		return nil, core.ErrScopeMismatch
	}
	sig, e := newIdentitySignatures()
	if e != nil {
		return nil, e
	}
	return &backupserver.Server{Ready: func(c context.Context) error {
		status, e := keys.InstanceLocker().Status(c, cfg.InstanceID)
		if e != nil {
			return e
		}
		if !status.Unlocked {
			return core.ErrInstanceSealed
		}
		return nil
	}, ID: cfg.InstanceID, Environment: cfg.Environment, Identity: v.Device, DB: db.BackupTables(), Files: db.RecoveryFiles(), Verify: sig, Sign: func(c context.Context, m identity.PeerEnvelope) (identity.SignedPeerEnvelope, error) {
		h, e := keys.Devices().Open(c, lease)
		if e != nil {
			return identity.SignedPeerEnvelope{}, e
		}
		defer h.Destroy()
		return h.SignPeerEnvelope(c, m)
	}}, nil
}
func StartBackupHTTPS(c context.Context, db *sqlite.Store, keys *keyruntime.KeyRuntime, cfg config.Config, l secret.InstanceUnlockLease) (*ownerhttps.Server, error) {
	h, e := newBackupServer(c, db, keys, cfg, l)
	if e != nil {
		return nil, e
	}
	o := cfg.OwnerHTTPS
	return ownerhttps.Start(c, o.ListenAddress, o.CertificateFile, o.PrivateKeyFile, o.ClientCAFile, h)
}
