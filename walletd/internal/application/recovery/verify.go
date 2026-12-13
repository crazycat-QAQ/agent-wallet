package recovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	mg "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func (s *Service) expected(tx storage.TxPorts, b mg.Body) (source, error) {
	if b.ConfigID != [32]byte{} {
		return s.source(tx, b)
	}
	var v source
	ref := b.WalletRef()
	w, e := tx.Wallets().Get(tx.Context(), ref)
	if e != nil {
		return v, e
	}
	if w.Version != b.ExpectedVersion || w.Mode != core.WalletLocalHD || s.Role != core.RoleLocal {
		return v, core.ErrScopeMismatch
	}
	r, e := tx.LocalHD().GetRoot(tx.Context(), ref)
	if e != nil {
		return v, e
	}
	v.id = model.Identity{Kind: model.LocalHD, HD: wallet.LocalHDBackupIdentity{Binding: r.Creation.Binding, Environment: s.Environment, BackendID: r.BackendID, Root: r.Root, Encoding: r.Encoding, HasPassphrase: r.HasPassphrase}}
	v.packet = hex.EncodeToString(b.PackageHash[:])
	return v, v.id.Validate()
}
func (s *Service) verifyFile(ctx context.Context, src source, key secret.SecretBytes) error {
	file, e := s.Inventory.Read(ctx, src.id, src.packet)
	if e != nil {
		return e
	}
	if src.id.Kind == model.LocalHD {
		p, e := wallet.NewLocalHDRecoveryPackage(file.Ciphertext)
		if e != nil {
			return e
		}
		_, e = s.HD.Verify(ctx, p, src.id.HD, key)
		return e
	}
	p, e := wallet.NewConfigBackup(file.Ciphertext)
	if e != nil {
		return e
	}
	grant, e := s.Registry.Open(ctx, src.id.MPC.Protection, key)
	if e != nil {
		return e
	}
	defer grant.Close()
	v, e := s.CMP.Restore(ctx, backupIdentity(src.id.MPC), p, grant)
	v.Destroy()
	return e
}
func verificationState(e error) string {
	switch {
	case e == nil:
		return "VERIFIED"
	case errors.Is(e, core.ErrNotFound):
		return "MISSING"
	case errors.Is(e, core.ErrRecoveryPackageInvalid), errors.Is(e, core.ErrAuthenticationFailed), errors.Is(e, core.ErrScopeMismatch):
		return "VERIFY_FAILED"
	default:
		return "UNAVAILABLE"
	}
}
func (s *Service) VerifySealed(ctx context.Context, q mg.Request, in mg.Input) (mg.Result, error) {
	if (q.Body.Action != mg.MPCVerify && q.Body.Action != mg.VerifyStored) || in.Package.Len() != 0 {
		return mg.Result{}, core.ErrInvalidArgument
	}
	return s.verify(ctx, q, in, q.Body.Action+".sealed")
}
func (s *Service) verify(ctx context.Context, q mg.Request, in mg.Input, action identity.APIAction) (mg.Result, error) {
	var out mg.Result
	b := q.Body
	if in.RecoveryKey.Len() != 32 || in.Password.Len()+in.Mnemonic.Len()+in.Passphrase.Len() != 0 || in.Package.Len() != 0 && b.Action != mg.VerifyStored {
		return out, core.ErrInvalidArgument
	}
	p, h, e := s.ownerAs(ctx, q, action)
	if e != nil {
		return out, e
	}
	var src source
	e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error { var e error; src, e = s.expected(tx, b); return e })
	if e != nil {
		return out, e
	}
	// An existing v1 HD file can be registered by its independently signed hash.
	var imported *model.Metadata
	var result error
	if in.Package.Len() == 0 {
		result = s.verifyFile(ctx, src, in.RecoveryKey)
	} else {
		if in.Package.Hash() != b.PackageHash {
			return out, core.ErrScopeMismatch
		}
		// Only a package missing from the index needs initial file publication.
		// An indexed package is always checked at its recorded location, even when
		// the caller also supplies a copy. Failure must replace the last health result.
		x := s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			meta, e := tx.Recovery().Package(tx.Context(), b.WalletRef(), src.packet)
			if e != nil {
				return e
			}
			if meta.Identity != src.id {
				return core.ErrScopeMismatch
			}
			return nil
		})
		switch {
		case x == nil:
			result = s.verifyFile(ctx, src, in.RecoveryKey)
		case errors.Is(x, core.ErrNotFound):
			meta, e := s.HD.Verify(ctx, in.Package, src.id.HD, in.RecoveryKey)
			if e != nil {
				return out, e
			}
			file := model.Envelope{Version: model.EnvelopeVersion, Identity: src.id, Ciphertext: in.Package.Bytes()}
			if e = s.Inventory.Files.Put(ctx, file); e != nil {
				return out, e
			}
			read, e := s.Inventory.Files.Get(ctx, src.packet)
			if e != nil {
				return out, e
			}
			if read.Identity != src.id || read.ID() != src.packet {
				return out, core.ErrScopeMismatch
			}
			pkg, e := wallet.NewLocalHDRecoveryPackage(read.Ciphertext)
			if e != nil {
				return out, e
			}
			_, result = s.HD.Verify(ctx, pkg, src.id.HD, in.RecoveryKey)
			imported = &model.Metadata{ID: src.packet, Location: src.packet, Identity: src.id, CreatedAt: meta.CreatedAt.UTC()}
		default:
			return out, x
		}
	}
	v := model.Verification{PackageID: src.packet, Operation: b.Operation, Identity: src.id, BodyHash: h, State: verificationState(result), CheckedAt: time.Now().UTC()}
	replay, e := s.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.Operation, BodyType: q.Proof.Message.Header.BodyType, BodyHash: h}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if _, e := s.Owner.CurrentOwner(c, tx, p); e != nil {
			return nil, e
		}
		now, e := s.expected(tx, b)
		if e != nil {
			return nil, e
		}
		if now != src {
			return nil, core.ErrVersionConflict
		}
		if imported != nil {
			old, x := tx.Recovery().Package(c, b.WalletRef(), src.packet)
			if errors.Is(x, core.ErrNotFound) {
				x = tx.Recovery().PutPackage(c, *imported)
			} else if x == nil && old.Identity != src.id {
				return nil, core.ErrScopeMismatch
			}
			if x != nil {
				return nil, x
			}
		}
		if e = tx.Recovery().RecordVerification(c, v); e != nil {
			return nil, e
		}
		return json.Marshal(v)
	})
	if e != nil {
		return out, e
	}
	var saved model.Verification
	if json.Unmarshal(replay.Operation.Result, &saved) != nil || saved.Validate() != nil || saved.BodyHash != h || saved.Identity != src.id || saved.PackageID != src.packet {
		return out, core.ErrStorageFailure
	}
	if saved.State != v.State {
		return out, core.ErrIdempotencyConflict
	}
	return mg.Result{State: saved.State, OperationID: saved.Operation}, nil
}
