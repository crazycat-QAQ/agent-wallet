//go:build linux || darwin

package composition

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	walletapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync/atomic"
	"testing"
)

type failingRecoveryRegistry struct {
	backupkey.Local
	peerSaved    chan struct{}
	fail         atomic.Bool
	wraps, opens atomic.Int32
}
type failingRecoveryKey struct {
	port.BackupKeyProtector
	registry *failingRecoveryRegistry
}

func (reg *failingRecoveryRegistry) Open(c context.Context, ref wm.BackupProtection, input secret.SecretBytes) (port.BackupKeyProtector, error) {
	p, e := reg.Local.Open(c, ref, input)
	if e != nil {
		return nil, e
	}
	return failingRecoveryKey{p, reg}, nil
}
func (p failingRecoveryKey) Wrap(c context.Context, v port.BackupWrapContext, dek secret.SecretBytes) ([]byte, error) {
	p.registry.wraps.Add(1)
	return p.BackupKeyProtector.Wrap(c, v, dek)
}
func (p failingRecoveryKey) Unwrap(c context.Context, v port.BackupWrapContext, raw []byte) (secret.SecretBytes, error) {
	p.registry.opens.Add(1)
	if p.registry.fail.Load() {
		select {
		case <-p.registry.peerSaved:
		case <-c.Done():
			return secret.SecretBytes{}, c.Err()
		}
		return secret.SecretBytes{}, core.ErrAuthorizationUnavailable
	}
	return p.BackupKeyProtector.Unwrap(c, v, raw)
}
func TestBackupProtectorFailureResumesPersistedCandidate(t *testing.T) {
	f, q := protectedTask(t)
	c := storage.PeerAdmission(context.Background())
	reg := &failingRecoveryRegistry{peerSaved: make(chan struct{})}
	reg.fail.Store(true)
	flow, e := walletapp.NewMPCCreation(f.a.s, core.RoleLocal, newEnvelopeCipher(), f.a.f.keys.OpenMPCProtection, tauruscmp.RecoveryCodec{}, reg, recoveryInventory(f.a.s, f.a.f.cfg).Files, tauruscmp.ConfigEncodingVersion, tauruscmp.LibraryCommit)
	if e != nil {
		t.Fatal(e)
	}
	lease, e := f.a.f.keys.InstanceLocker().Unseal(c, f.a.f.cfg.InstanceID, secret.UnlockRequest{Password: managementTestSecret(t, "CANARY-local-node-password"), Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeDeviceAudit, secret.PurposeMTLS, secret.PurposeInstanceAuthentication}}})
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.localNode.InstallStartupLease(c, lease); e != nil {
		t.Fatal(e)
	}
	row, e := f.a.provider.(taskHost).TaskParticipant().Task(c, q.ID)
	if e != nil {
		t.Fatal(e)
	}
	rk, _ := secret.NewSecretBytes(testRecovery(f.a))
	defer rk.Destroy()
	if e = flow.Provision(c, lease, row, managementTestSecret(t, testWalletPassword(f.a)), rk); e != nil {
		t.Fatal(e)
	}
	_, b := nodesFor(f)
	aEngine, _ := tauruscmp.NewKeygen(core.RoleLocal, flow.Stage)
	bEngine, _ := tauruscmp.NewKeygen(core.RolePolicy, func(c context.Context, d m.Descriptor, i mpc.ConfigInfo, blob secret.SecretBytes) error {
		e := b.Stage(c, d, i, blob)
		close(reg.peerSaved)
		return e
	})
	client := creationEndpoint(t, f, &protectedKeygen{Protocol: aEngine, MPCCreation: flow}, stageFault{b, bEngine}, nil)
	if e = client.Run(c, q.ID); e == nil {
		t.Fatal("failed restore produced READY")
	}
	before, state, old := storedCandidate(t, f.a, q)
	if state != core.WalletMaterialStaged || old.State != m.Unknown {
		t.Fatal("candidate lost", state, old.State)
	}
	var digest [32]byte
	e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		b, e := tx.MPCConfigs().Backup(tx.Context(), old.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if b.Verified {
			return core.ErrInvalidTransition
		}
		digest = b.Package.Hash()
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	reg.fail.Store(false)
	if e = client.Run(c, q.ID); e != nil {
		t.Fatal("resume", e)
	}
	after, state, same := storedCandidate(t, f.a, q)
	if before != after || old != same || state != core.WalletActive || reg.wraps.Load() != 1 || reg.opens.Load() != 2 {
		t.Fatal("replaced task or package")
	}
	e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		b, e := tx.MPCConfigs().Backup(tx.Context(), old.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if !b.Verified || b.Package.Hash() != digest {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
