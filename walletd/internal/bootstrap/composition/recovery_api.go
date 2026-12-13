//go:build linux || darwin

package composition

import (
	"context"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupserver"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"net/http"
)

func recoveryAdmin(next http.Handler, db storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, c protocol.ManagementCodec, id protocol.CanonicalCodec, probe func(context.Context, core.WalletRef) string) (http.Handler, error) {
	s, e := nodeRecoveryService(db, keys, cfg, c, probe)
	if e != nil {
		return nil, e
	}
	return api.RecoveryRoutes(next, s, c, id), nil
}
func nodeRecoveryService(db storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, c protocol.ManagementCodec, probe func(context.Context, core.WalletRef) string) (*recovery.Service, error) {
	inventory := recoveryInventory(db, cfg, keys)
	owner, e := NewAuthenticators(db, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	az, e := NewAPIAuthorizer(db, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	replay, e := NewReplayGuard(db, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	s := &recovery.Service{WalletReadiness: probe, Inventory: inventory, Owner: owner, Authorize: az, Replay: replay, Codec: c, Instance: cfg.InstanceID, Role: cfg.NodeRole, Environment: cfg.Environment, CMP: tauruscmp.RecoveryCodec{}, Encoding: tauruscmp.ConfigEncodingVersion, Library: tauruscmp.LibraryCommit, Registry: backupkey.Local{}, OpenKey: keys.OpenMPCConfigKey, Cipher: newEnvelopeCipher()}
	if cfg.NodeRole == core.RoleLocal {
		s.HD, e = newLocalHDBackups(keys)
		if e != nil {
			return nil, e
		}
	}
	return s, nil
}

func recoveryInventory(db storage.UnitOfWork, cfg config.Config, runtime ...*keyruntime.KeyRuntime) recovery.Inventory {
	var f files.RecoveryStore
	if p, ok := db.(interface{ RecoveryFiles() files.RecoveryStore }); ok {
		f = p.RecoveryFiles()
	} else {
		f = localfs.NewRecoveryFiles(localfs.Options{Path: cfg.DataDirectory + ".recovery-packages", DevelopmentMode: cfg.DevelopmentMode, AIUID: cfg.AIUID})
	}
	if len(runtime) == 1 && len(cfg.BackupEndpoints) > 0 {
		sig, e := newIdentitySignatures()
		if e == nil {
			f = backupserver.Destinations{RecoveryStore: f, Profiles: cfg.BackupEndpoints, Sign: runtime[0].SignBackupAccess, Attest: runtime[0].AttestBackupReadback, Verify: sig}
		}
	}
	return recovery.Inventory{DB: db, Files: f}
}

func maintenanceWorkers(store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, reconcile func(context.Context, core.WalletRef) error) []workers.Worker {
	svc := &recovery.Service{Inventory: recoveryInventory(store, cfg, keys), Instance: cfg.InstanceID, Role: cfg.NodeRole, Environment: cfg.Environment, Encoding: tauruscmp.ConfigEncodingVersion, Library: tauruscmp.LibraryCommit}
	return workers.Maintenance(store, cfg.InstanceID, cfg.NodeRole, cfg.TrustedJournalHeads, svc.CheckActiveBackup, reconcile)
}
