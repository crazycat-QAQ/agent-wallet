package wallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Read back the independently stored package and open the full native Config.
// If anything fails, the existing encrypted candidate remains recoverable by
// the original task, and no READY receipt can be issued.
func (s *MPCCreation) PrepareBackup(ctx context.Context, r m.Record) error {
	d := r.Descriptor
	id := core.OperationID(d.Scope.Operation.WalletCreationID)
	sid := d.Scope.SessionID
	var v storage.ConfigCandidate
	var encrypted secret.EncryptedSecretEnvelope
	var profile string
	var pendingRead *model.Metadata
	var recheck bool
	var saved storage.ConfigBackupRecord
	var expected mpc.BackupIdentity
	e := s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		v, encrypted, e = s.candidate(c, tx, r)
		if e != nil {
			return e
		}
		expected, e = s.backupIdentity(c, tx, r, v)
		if e != nil {
			return e
		}
		row, x := tx.OwnerTasks().Get(c, s.ref(r).InstanceID, id)
		if x != nil {
			return x
		}
		profile = row.Task.Destinations.For(s.role)
		saved, e = tx.MPCConfigs().Backup(c, sid)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e == nil && saved.Verified {
			e = s.checkVerifiedBackup(c, tx, r, expected, saved)
			if errors.Is(e, errBackupRecheck) {
				recheck = true
				return nil
			}
			if e == nil && profile != "" {
				_, x := tx.Peering().GetVersion(c, s.ref(r).InstanceID, peer.CreationRecord, string(id), 1)
				if errors.Is(x, core.ErrNotFound) {
					h := saved.Package.Hash()
					meta, x := tx.Recovery().Package(c, s.ref(r), hex.EncodeToString(h[:]))
					if x != nil {
						return x
					}
					pendingRead = &meta
				} else if x != nil {
					return x
				}
			}
			return e
		}
		return e
	})
	if e != nil {
		return e
	}
	if saved.Verified && !recheck {
		if pendingRead != nil {
			packet, x := files.Read(ctx, s.files, *pendingRead)
			if x != nil {
				return x
			}
			if packet.ID() != pendingRead.ID || packet.Identity != pendingRead.Identity {
				return core.ErrScopeMismatch
			}
		}
		return nil
	}
	g, e := s.input(id)
	if e != nil {
		return e
	}
	aad := MPCConfigAAD(d, s.role, v.ConfigID)
	e = g.Use(ctx, func(c context.Context, w secret.WalletKeyEnvelope, h secret.DataKeyHandle, rk crypto.BackupKeyProtector) error {
		online, e := s.cipher.Decrypt(c, encrypted, aad, h)
		if e != nil {
			return e
		}
		defer online.Destroy()
		if saved.Package.Size() == 0 {
			packet, e := s.backups.Seal(c, expected, online, rk)
			if e != nil {
				return e
			}
			e = s.store.WithinTransaction(c, func(tx storage.TxPorts) error { return tx.MPCConfigs().StoreBackup(tx.Context(), sid, packet) })
			if e != nil {
				return e
			}
		}
		e = s.store.WithinTransaction(c, func(tx storage.TxPorts) error {
			var e error
			saved, e = tx.MPCConfigs().Backup(tx.Context(), sid)
			return e
		})
		if e != nil {
			return e
		}
		file := model.Envelope{Version: model.EnvelopeVersion, Identity: expected.Inventory(s.encoding, s.library), Ciphertext: saved.Package.Bytes()}
		placement, e := files.Publish(c, s.files, profile, sid, file, func(disk model.Envelope) error {
			if disk.Validate() != nil || disk.Identity != file.Identity || disk.ID() != file.ID() {
				return core.ErrRecoveryPackageInvalid
			}
			packet, e := wm.NewConfigBackup(disk.Ciphertext)
			if e != nil {
				return e
			}
			restored, e := s.backups.Restore(c, expected, packet, rk)
			if e != nil {
				return e
			}
			defer restored.Destroy()
			return compareConfig(online, restored)
		})
		if e != nil {
			return e
		}
		proof, e := g.AttestBackup(c, r, v, saved.Package.Hash(), placement.Commitment())
		if e != nil {
			return e
		}
		return s.store.WithinTransaction(c, func(tx storage.TxPorts) error {
			c := tx.Context()
			current, _, e := s.candidate(c, tx, r)
			if e != nil {
				return e
			}
			if current != v {
				return core.ErrVersionConflict
			}
			read, e := tx.MPCConfigs().Backup(c, sid)
			if e != nil {
				return e
			}
			if read.Package.Hash() != saved.Package.Hash() {
				return core.ErrVersionConflict
			}
			meta := model.Metadata{Placement: placement, ID: file.ID(), Identity: file.Identity, Location: file.ID(), CreatedAt: time.UnixMilli(int64(expected.CreatedAt)).UTC()}
			if e := tx.Recovery().PutPackage(c, meta); e != nil {
				return e
			}
			if read.FileVerifiedAt != 0 {
				return s.checkVerifiedBackup(c, tx, r, expected, read)
			}
			if e = tx.MPCConfigs().MarkBackupVerified(c, sid, saved.Package, proof); e != nil {
				return e
			}
			if read.Verified {
				return nil
			}
			if e := advanceWallet(c, tx, w.Ref, core.WalletMaterialStaged, core.WalletBackupReady); e != nil {
				return e
			}
			// A failed staging attempt can leave the original commit waiting in backoff.
			if s.role == core.RoleLocal && r.State == m.Unknown {
				return tx.Work().WakeWalletTask(c, w.Ref, id)
			}
			return nil
		})
	})
	if e == nil {
		s.release(id)
	}
	return e
}

func (s *MPCCreation) backupIdentity(c context.Context, tx storage.TxPorts, r m.Record, v storage.ConfigCandidate) (mpc.BackupIdentity, error) {
	var zero mpc.BackupIdentity
	d := r.Descriptor
	id := core.OperationID(d.Scope.Operation.WalletCreationID)
	row, e := tx.OwnerTasks().Get(c, s.ref(r).InstanceID, id)
	if e != nil {
		return zero, e
	}
	if row.SessionID != d.Scope.SessionID || row.Task.Wallet.WalletID != d.Scope.WalletID || v.Descriptor != r.DescriptorHash {
		return zero, core.ErrScopeMismatch
	}
	scope, e := mpc.ConfigScopeFor(d, s.role)
	if e != nil {
		return zero, e
	}
	return mpc.BackupIdentity{Protection: row.Task.BackupFor(s.role), Scope: scope, CreationID: id, SessionID: row.SessionID, CreatedAt: d.CreatedAt, ConfigID: v.ConfigID, Root: v.RootPublic, ChainHash: v.ChainHash}, nil
}

var errBackupRecheck = errors.New("historical backup requires authenticated verification")

func (s *MPCCreation) checkVerifiedBackup(c context.Context, tx storage.TxPorts, r m.Record, expected mpc.BackupIdentity, saved storage.ConfigBackupRecord) error {
	pkg := saved.Package
	if e := s.backups.CheckPackage(expected, pkg); e != nil {
		return e
	}
	ready, e := tx.Peering().GetVersion(c, s.ref(r).InstanceID, peer.CreationRecord, string(expected.CreationID), 1)
	if errors.Is(e, core.ErrNotFound) {
		w, e := tx.Wallets().Get(c, s.ref(r))
		if e != nil {
			return e
		}
		if w.State != core.WalletBackupReady {
			return core.ErrWalletCreationUncertain
		}
		if saved.FileVerifiedAt == 0 {
			return errBackupRecheck
		}
		id := expected.Inventory(s.encoding, s.library)
		h := pkg.Hash()
		meta, e := tx.Recovery().Package(c, id.Wallet(), hex.EncodeToString(h[:]))
		if errors.Is(e, core.ErrNotFound) {
			return errBackupRecheck
		}
		if e != nil {
			return e
		}
		if meta.Identity != id {
			return core.ErrScopeMismatch
		}
		{
			row, e := tx.OwnerTasks().Get(c, s.ref(r).InstanceID, expected.CreationID)
			if e != nil || meta.Placement.Profile != row.Task.Destinations.For(s.role) {
				return core.ErrScopeMismatch
			}
			if meta.Placement.Profile != "" {
				return nil
			}
		}
		_, e = s.readFile(c, expected, pkg)
		if errors.Is(e, core.ErrNotFound) {
			return errBackupRecheck
		}
		return e
	}
	if e != nil {
		return e
	}
	var signed wm.CreationStatement
	if ready.Body.State != "CREATE_READY" || json.Unmarshal(ready.Body.Payload, &signed) != nil || signed.SessionID != expected.SessionID || signed.Descriptor != r.DescriptorHash || signed.Material.Backup != pkg.Hash() || signed.Material.Config != expected.ConfigID || signed.Material.Public.Root != expected.Root || signed.Material.Public.Chain != expected.ChainHash || signed.Material.Public.Parties != r.Descriptor.Scope.ParticipantSet {
		return core.ErrWalletCreationUncertain
	}
	return nil
}
func (s *MPCCreation) VerifiedBackup(c context.Context, tx storage.TxPorts, r m.Record) (mpc.BackupIdentity, wm.ConfigBackup, error) {
	var empty mpc.BackupIdentity
	var zero wm.ConfigBackup
	v, e := tx.MPCConfigs().Candidate(c, r.Descriptor.Scope.SessionID)
	if e != nil {
		return empty, zero, e
	}
	expected, e := s.backupIdentity(c, tx, r, v)
	if e != nil {
		return empty, zero, e
	}
	saved, e := tx.MPCConfigs().Backup(c, expected.SessionID)
	if e != nil {
		return empty, zero, e
	}
	if !saved.Verified {
		return empty, zero, core.ErrWalletCreationUncertain
	}
	if e = s.checkVerifiedBackup(c, tx, r, expected, saved); e != nil {
		return empty, zero, e
	}
	return expected, saved.Package, nil
}

// Restore authenticates the selected ciphertext again before external export,
// including when the persisted packet predates the first signed READY.
func (s *MPCCreation) VerifyExport(ctx context.Context, id mpc.BackupIdentity, pkg wm.ConfigBackup, credential secret.SecretBytes) error {
	key, e := s.registry.Open(ctx, id.Protection, credential)
	if e != nil {
		return e
	}
	defer key.Close()
	plain, e := s.backups.Restore(ctx, id, pkg, key)
	plain.Destroy()
	return e
}

func (s *MPCCreation) readFile(ctx context.Context, expected mpc.BackupIdentity, pkg wm.ConfigBackup) (wm.ConfigBackup, error) {
	h := pkg.Hash()
	id := hex.EncodeToString(h[:])
	file, e := s.files.Get(ctx, id)
	if e != nil {
		return wm.ConfigBackup{}, e
	}
	if file.Validate() != nil || file.ID() != id || file.Identity != expected.Inventory(s.encoding, s.library) {
		return wm.ConfigBackup{}, core.ErrRecoveryPackageInvalid
	}
	return wm.NewConfigBackup(file.Ciphertext)
}
