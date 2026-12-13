package management

import (
	"context"
	"encoding/hex"
	"errors"
	walletapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) backupRequest(ctx context.Context, b model.Body, pwd secret.SecretBytes) (wallet.LocalHDBackupRequest, error) {
	var root wallet.LocalHDRootRecord
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), b.WalletRef())
		if e != nil {
			return e
		}
		if w.Version != b.ExpectedVersion {
			return core.ErrVersionConflict
		}
		if w.State == core.WalletLocked {
			return core.ErrWalletLocked
		}
		root, e = tx.LocalHD().GetRoot(tx.Context(), w.Ref)
		return e
	})
	if e != nil {
		return wallet.LocalHDBackupRequest{}, e
	}
	l, e := s.d.WalletLocker.Unlock(ctx, b.WalletRef(), secret.UnlockRequest{Password: pwd, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed, secret.PurposeMnemonic, secret.PurposeBIP39Passphrase}}})
	if e != nil {
		return wallet.LocalHDBackupRequest{}, e
	}
	delete(s.wallets, b.WalletRef())
	return wallet.LocalHDBackupRequest{Root: root.Creation.Binding, BackendID: root.BackendID, Lease: l}, nil
}

func (s *Service) Backup(ctx context.Context, q model.Request, input model.Input) (out model.Result, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrRecoveryPackageInvalid
		}
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Body.Action != model.Backup {
		return out, core.ErrInvalidArgument
	}
	if !s.remoteLocked(ctx) {
		if e := s.enter(ctx); e != nil {
			return out, e
		}
		defer s.leave()
	}
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if e := input.Validate(q.Body.Action); e != nil {
		return out, e
	}
	if input.RecoveryKey.Len() != wallet.RecoveryKeyBytes || input.Password.Len() == 0 {
		return out, core.ErrInvalidArgument
	}
	if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
		return out, e
	}
	req, e := s.backupRequest(ctx, q.Body, input.Password)
	if e != nil {
		return out, e
	}
	defer s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
	var a model.Artifact
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = tx.Management().Artifact(tx.Context(), q.Body.WalletRef(), q.Body.Operation)
		return e
	})
	if e == nil {
		var identity wallet.LocalHDBackupIdentity
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			root, e := tx.LocalHD().GetRoot(tx.Context(), q.Body.WalletRef())
			if e != nil {
				return e
			}
			identity = wallet.LocalHDBackupIdentity{Binding: root.Creation.Binding, Environment: s.d.Environment, BackendID: root.BackendID, Root: root.Root, Encoding: root.Encoding, HasPassphrase: root.HasPassphrase}
			return nil
		})
		if e != nil {
			return out, e
		}
		if _, e = s.d.Backups.Verify(ctx, a.Package, identity, input.RecoveryKey); e != nil {
			return out, e
		}
	} else {
		if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
		pkg, e := s.d.Backups.Create(ctx, req, input.RecoveryKey)
		if e != nil {
			return out, e
		}
		ss, e := s.begin(ctx)
		if e != nil {
			return out, e
		}
		defer ss.close()
		a = model.Artifact{Wallet: q.Body.WalletRef(), ID: q.Body.Operation, Request: q.Body.Ref(), Package: pkg, CreatedAt: s.d.Now().UTC()}
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
				return e
			}
			w, e := tx.Wallets().Get(tx.Context(), a.Wallet)
			if e != nil {
				return e
			}
			if w.Version != q.Body.ExpectedVersion {
				return core.ErrVersionConflict
			}
			if e := s.fact(tx.Context(), tx, ss, a.Wallet, model.Event("mgmt-backup-", a.ID), audit.WalletBackupCreated, q.Body.ExpectedVersion, pkg.Hash()); e != nil {
				return e
			}
			return tx.Management().PutArtifact(tx.Context(), a)
		})
		if e != nil {
			return out, e
		}
	}
	id, e := s.recoveryIdentity(ctx, q.Body)
	if e != nil {
		return out, e
	}
	file := recovery.Envelope{Version: 1, Identity: id, Ciphertext: a.Package.Bytes()}
	place, e := files.Publish(ctx, s.d.Inventory.Files, q.Body.BackupProfile, string(q.Body.Operation), file, func(disk recovery.Envelope) error {
		if disk.Identity != id || disk.ID() != file.ID() {
			return core.ErrScopeMismatch
		}
		pkg, e := wallet.NewLocalHDRecoveryPackage(disk.Ciphertext)
		if e != nil {
			return e
		}
		_, e = s.d.Backups.Verify(ctx, pkg, id.HD, input.RecoveryKey)
		return e
	})
	if e != nil {
		return out, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, x := s.d.Auth.CurrentOwner(tx.Context(), tx, p); x != nil {
			return x
		}
		return tx.Recovery().PutPackage(tx.Context(), recovery.Metadata{Identity: id, ID: file.ID(), Location: file.ID(), Placement: place, CreatedAt: a.CreatedAt.UTC()})
	})
	if e != nil {
		return out, e
	}
	if _, _, e = s.owner(ctx, q); e != nil {
		return out, e
	}
	return model.Result{OperationID: q.Body.Operation, Package: a.Package.Bytes()}, nil
}

func (s *Service) VerifyBackup(ctx context.Context, q model.Request, input model.Input) (out model.Result, err error) {
	defer func() {
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Body.Action != model.VerifyBackup {
		return out, core.ErrInvalidArgument
	}
	if !s.remoteLocked(ctx) {
		if e := s.enter(ctx); e != nil {
			return out, e
		}
		defer s.leave()
	}
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if e := input.Validate(q.Body.Action); e != nil {
		return out, e
	}
	if input.Package.Len() == 0 || input.Package.Hash() != q.Body.PackageHash || input.RecoveryKey.Len() != wallet.RecoveryKeyBytes {
		return out, core.ErrInvalidArgument
	}
	if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
		return out, e
	}
	// When this package has required remote destinations, VerifyBackup uses
	// their live readback as input even if an Owner also supplied a copy.
	var indexed recovery.Metadata
	x := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		indexed, e = tx.Recovery().Package(tx.Context(), q.Body.WalletRef(), hex.EncodeToString(q.Body.PackageHash[:]))
		return e
	})
	if x != nil && !errors.Is(x, core.ErrNotFound) {
		return out, x
	}
	if x == nil && indexed.Placement.Profile != "" {
		disk, e := files.Read(ctx, s.d.Inventory.Files, indexed)
		if e != nil {
			return out, e
		}
		if disk.Identity != indexed.Identity || disk.ID() != indexed.ID {
			return out, core.ErrScopeMismatch
		}
		input.Package, e = wallet.NewLocalHDRecoveryPackage(disk.Ciphertext)
		if e != nil {
			return out, e
		}
	}
	// A retained verification can be replayed after the wallet moved forward;
	// it still checks the actual recovery key rather than trusting a flag.
	prior, e := s.d.Readiness.Inspect(ctx, q.Body.WalletRef(), q.Body.VerificationID)
	var req wallet.LocalHDBackupRequest
	if e == nil {
		v := prior.Verification
		if v.Creation.CreationID != q.Body.Creation || v.PackageHash != q.Body.PackageHash {
			return out, core.ErrIdempotencyConflict
		}
		if _, e = s.d.Backups.Verify(ctx, input.Package, v.Backup.Identity, input.RecoveryKey); e != nil {
			return out, e
		}
		if s.remoteLocked(ctx) {
			if e = s.d.Passwords.VerifyWalletPassword(ctx, q.Body.WalletRef(), q.Body.ExpectedVersion, input.Password); e != nil {
				return out, e
			}
			if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
					return e
				}
				return tx.Management().CompleteRemoteAction(tx.Context(), q.Body.Ref())
			}); e != nil {
				return out, e
			}
		}
		return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
	} else {
		if !errors.Is(e, core.ErrNotFound) && !errors.Is(e, core.ErrIdempotencyConflict) {
			return out, e
		}
		var active bool
		if x := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			w, x := tx.Wallets().Get(tx.Context(), q.Body.WalletRef())
			active = w.State == core.WalletActive
			return x
		}); x != nil {
			return out, x
		}
		if active {
			if s.remoteLocked(ctx) {
				return out, core.ErrInvalidTransition
			}
			return s.verifyCurrentBackup(ctx, q, input, p, hash)
		}
		req, e = s.backupRequest(ctx, q.Body, input.Password)
		if e != nil {
			return out, e
		}
		defer s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	_, e = s.d.Readiness.MarkReadyRecorded(ctx, wallet.LocalHDBackupReadyRequest{Backup: req, CreationID: q.Body.Creation, VerificationID: q.Body.VerificationID}, input.Package, input.RecoveryKey, backupRecorder{s, q, p, ss})
	if e != nil {
		return out, e
	}
	return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
}

type backupRecorder struct {
	s  *Service
	q  model.Request
	p  identity.PrincipalContext
	ss sessions
}

var _ walletapp.BackupReadinessObserver = backupRecorder{}

func (r backupRecorder) CommitBackupReady(ctx context.Context, tx storage.TxPorts, result wallet.LocalHDBackupReadyResult) error {
	if _, e := r.s.d.Auth.CurrentOwner(ctx, tx, r.p); e != nil {
		return e
	}
	if r.s.remoteLocked(ctx) {
		if e := tx.Management().CompleteRemoteAction(ctx, r.q.Body.Ref()); e != nil {
			return e
		}
	}
	return r.s.fact(ctx, tx, r.ss, r.q.Body.WalletRef(), model.Event("mgmt-verified-", r.q.Body.VerificationID), audit.WalletBackupVerified, result.Verification.ReadyWalletVersion, result.Verification.PackageHash)
}

// Runtime verification never rewrites the immutable initial readiness checkpoint.
func (s *Service) verifyCurrentBackup(ctx context.Context, q model.Request, input model.Input, p identity.PrincipalContext, hash identity.MessageDigest) (model.Result, error) {
	req, e := s.backupRequest(ctx, q.Body, input.Password)
	if e != nil {
		return model.Result{}, e
	}
	defer s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
	ss, e := s.begin(ctx)
	if e != nil {
		return model.Result{}, e
	}
	defer ss.close()
	e = s.d.Export.WithBackupMaterial(ctx, req, func(c context.Context, id wallet.LocalHDBackupIdentity, _ wallet.ImportedMnemonicMaterial) error {
		if _, e := s.d.Backups.Verify(c, input.Package, id, input.RecoveryKey); e != nil {
			return e
		}
		return s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
			if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
				return e
			}
			w, e := tx.Wallets().Get(tx.Context(), q.Body.WalletRef())
			if e != nil {
				return e
			}
			root, e := tx.LocalHD().GetRoot(tx.Context(), w.Ref)
			if e != nil {
				return e
			}
			if w.State != core.WalletActive || w.Version != q.Body.ExpectedVersion || root.Creation.CreationID != q.Body.Creation {
				return core.ErrVersionConflict
			}
			return s.fact(tx.Context(), tx, ss, w.Ref, model.Event("mgmt-verified-", q.Body.VerificationID), audit.WalletBackupVerified, w.Version, [32]byte(hash))
		})
	})
	if e != nil {
		return model.Result{}, e
	}
	return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
}

func (s *Service) recoveryIdentity(ctx context.Context, b model.Body) (id recovery.Identity, err error) {
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), b.WalletRef())
		if e != nil {
			return e
		}
		if w.Version != b.ExpectedVersion {
			return core.ErrVersionConflict
		}
		root, e := tx.LocalHD().GetRoot(tx.Context(), w.Ref)
		if e != nil {
			return e
		}
		id = recovery.Identity{Kind: recovery.LocalHD, HD: wallet.LocalHDBackupIdentity{Binding: root.Creation.Binding, Environment: s.d.Environment, BackendID: root.BackendID, Root: root.Root, Encoding: root.Encoding, HasPassphrase: root.HasPassphrase}}
		return id.Validate()
	})
	return
}

func (s *Service) Restore(ctx context.Context, q model.Request, input model.Input) (model.Result, error) {
	var out model.Result
	if q.Body.Action != model.Restore || input.Validate(model.Restore) != nil {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	id, e := s.recoveryIdentity(ctx, q.Body)
	if e != nil {
		return out, e
	}
	if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
		return out, e
	}
	check := func(tx storage.TxPorts) error {
		if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), id.Wallet())
		if e != nil {
			return e
		}
		if w.Version != q.Body.ExpectedVersion {
			return core.ErrVersionConflict
		}
		return nil
	}
	packet, e := s.d.Inventory.Read(ctx, id, hex.EncodeToString(q.Body.PackageHash[:]))
	if e != nil {
		return out, e
	}
	pkg, e := wallet.NewLocalHDRecoveryPackage(packet.Ciphertext)
	if e != nil {
		return out, e
	}
	if _, e = s.d.Backups.Verify(ctx, pkg, id.HD, input.RecoveryKey); e != nil {
		return out, e
	}
	existing := func(tx storage.TxPorts) error {
		if e := check(tx); e != nil {
			return e
		}
		v, e := tx.Recovery().HD(tx.Context(), id.Wallet(), q.Body.Operation)
		if e != nil {
			return e
		}
		if v.PackageHash != pkg.Hash() || v.Source.Identity != id.HD {
			return core.ErrScopeMismatch
		}
		return nil
	}
	e = s.d.Store.WithinTransaction(ctx, existing)
	if errors.Is(e, core.ErrNotFound) {
		v, x := s.d.Backups.Restore(ctx, wallet.LocalHDRestoreRequest{Expected: id.HD, Target: wallet.LocalHDCandidateRequest{InstanceID: q.Body.Instance, CreationID: q.Body.Operation, Lease: s.instance, Password: input.Password}}, pkg, input.RecoveryKey)
		if x != nil {
			return out, x
		}
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if e := check(tx); e != nil {
				return e
			}
			return tx.Recovery().PutHD(tx.Context(), q.Body.Operation, v)
		})
	}
	if e != nil {
		return out, e
	}
	return model.Result{OperationID: q.Body.Operation, State: "CANDIDATE_STAGED"}, nil
}
