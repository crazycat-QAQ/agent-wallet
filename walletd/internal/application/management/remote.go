package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The remote dispatcher holds the same serial lock as local management across
// the history check and the operation. Only it can select sealed authorization.
type remoteLock struct{}

func (s *Service) remoteLocked(ctx context.Context) bool { return ctx.Value(remoteLock{}) == s }

func remoteIDs(p identity.SignedOwnerCommand, id string) bool {
	msg := p.Message
	return msg.MessageID == id && msg.Request.RequestID == id && msg.Request.IdempotencyKey == id && msg.Expiry > msg.IssuedAt && msg.Expiry-msg.IssuedAt <= identity.MessageTime((5*time.Minute).Milliseconds())
}

func (s *Service) RemoteWrite(ctx context.Context, q m.Request, box, pkg []byte) (out m.OperationReceipt, err error) {
	b := q.Body
	if m.SealedAction(b.Action) == "" || !remoteIDs(q.Proof, string(b.Operation)) {
		return out, core.ErrScopeMismatch
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	ctx = context.WithValue(ctx, remoteLock{}, s)
	p, h, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	digest := sha256.Sum256(box)
	pin, e := pairing.SealedRecipient(box)
	if e != nil || pin.Version != s.d.RecipientVersion || hex.EncodeToString(digest[:]) != b.InputID {
		return out, core.ErrAuthenticationFailed
	}
	var input m.Input
	if b.Action == m.VerifyBackup {
		input.Package, e = wallet.NewLocalHDRecoveryPackage(pkg)
		if e != nil || input.Package.Hash() != b.PackageHash {
			return out, core.ErrScopeMismatch
		}
	} else if pkg != nil {
		return out, core.ErrInvalidArgument
	}
	prior, e := s.operationReceipt(ctx, b, p, h, string(b.Operation), false)
	if e != nil || prior.Phase == "COMPLETED" || (prior.Phase == "ACCEPTED" && b.Action == identity.ActionWalletUnlock) {
		return prior, e
	}
	info, e := s.d.Codec.RemoteInputInfo(b, pin.Version, pin.KeyID)
	if e != nil {
		return out, e
	}
	e = s.d.OpenInput(ctx, s.instance, pin, info, box[36:], func(c context.Context, pw, rk secret.SecretBytes) error {
		if pw.Len() == 0 || ((b.Action == m.Backup || b.Action == m.VerifyBackup) && rk.Len() != 32) || ((b.Action == identity.ActionWalletCreate || b.Action == identity.ActionWalletUnlock) && rk.Len() != 0) {
			return core.ErrInvalidArgument
		}
		input.Password, input.RecoveryKey = pw, rk
		var e error
		switch b.Action {
		case identity.ActionWalletCreate:
			_, e = s.Create(c, q, input)
		case m.Backup:
			_, e = s.Backup(c, q, input)
		case m.VerifyBackup:
			_, e = s.VerifyBackup(c, q, input)
		case identity.ActionWalletUnlock:
			_, e = s.Unlock(c, q, input)
		}
		return e
	})
	if e != nil {
		return out, e
	}
	return s.operationReceipt(ctx, b, p, h, string(b.Operation), false)
}

func (s *Service) RemoteLookup(ctx context.Context, raw []byte, proof identity.SignedOwnerCommand) (out m.OperationReceipt, err error) {
	b, query, digest, progress, e := s.d.Codec.DecodeOperationLookup(raw)
	if e != nil {
		return out, e
	}
	action := identity.APIAction("owner.operation.read.instance")
	if b.Wallet != "" {
		action = "owner.operation.read.wallet"
	}
	p, e := s.authorizeRemoteRead(ctx, b, proof, query, digest, action)
	if e != nil {
		return out, e
	}
	h, e := s.d.Codec.HashManagement(b)
	if e != nil {
		return out, e
	}
	if progress {
		if e := s.enter(ctx); e != nil {
			return out, e
		}
		defer s.leave()
	}
	return s.operationReceipt(ctx, b, p, h, query, progress)
}

func (s *Service) authorizeRemoteRead(ctx context.Context, b m.Body, proof identity.SignedOwnerCommand, query string, digest identity.MessageDigest, action identity.APIAction) (identity.PrincipalContext, error) {
	msg := proof.Message
	if b.Environment != s.d.Environment || b.Instance != s.d.Instance || !remoteIDs(proof, query) || msg.Header.BodyHash != digest || msg.Header.Environment != b.Environment || msg.Header.Resource != b.Resource() || msg.CommandSequence != 1 || msg.PreviousCommandHash != (identity.MessageDigest{}) {
		return nil, core.ErrScopeMismatch
	}
	p, e := s.d.Auth.VerifyOwnerCommand(ctx, proof)
	if e != nil {
		return nil, e
	}
	return p, s.d.Authorize.Authorize(ctx, p, action, b.Resource())
}
func (s *Service) RemoteSnapshot(ctx context.Context, q m.Request) (m.Result, error) {
	if q.Body.Action != m.AdminRead {
		return m.Result{}, core.ErrScopeMismatch
	}
	h, e := s.d.Codec.HashManagement(q.Body)
	if e != nil {
		return m.Result{}, e
	}
	if e = s.enter(ctx); e != nil {
		return m.Result{}, e
	}
	defer s.leave()
	p, e := s.authorizeRemoteRead(ctx, q.Body, q.Proof, string(q.Body.Operation), h, "wallet.admin.snapshot")
	if e != nil {
		return m.Result{}, e
	}
	out, e := s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
	if e != nil {
		return m.Result{}, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); return e })
	if e != nil {
		return m.Result{}, e
	}
	return out, nil
}
func (s *Service) operationReceipt(ctx context.Context, b m.Body, p identity.PrincipalContext, h identity.MessageDigest, query string, progress bool) (m.OperationReceipt, error) {
	out := m.OperationReceipt{Version: 1, Role: core.RoleLocal, Environment: b.Environment, Instance: b.Instance, Query: query, Operation: b.Operation, BodyHash: hex.EncodeToString(h[:]), Phase: "UNOBSERVED"}
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Auth.CurrentOwner(c, tx, p); e != nil {
			return e
		}
		r, e := tx.Management().Get(c, b.Ref())
		if errors.Is(e, core.ErrNotFound) {
			if progress {
				head, e := tx.Replay().GetOwnerHead(c, b.Instance)
				if e != nil {
					return e
				}
				out.Progress = &m.OperationProgress{ObservedAt: s.d.Now().UnixMilli(), HeadSequence: strconv.FormatUint(uint64(head.Sequence), 10), HeadHash: hex.EncodeToString(head.CommandHash[:])}
			}
			return nil
		}
		if e != nil {
			return e
		}
		if (query == string(b.Operation) && r.CommandHash != p.SigningHash()) || r.BodyHash != h || r.Request.Proof.Message.Header.BodyType != identity.BodyType(m.SealedAction(b.Action)+".v1") {
			return core.ErrIdempotencyConflict
		}
		out.Phase = "ACCEPTED"
		result := map[string]any{"wallet_id": b.Wallet}
		switch b.Action {
		case identity.ActionWalletCreate:
			candidate, e := tx.LocalHD().GetReservation(c, b.Instance, b.Creation)
			if e != nil {
				return missingCheckpoint(e)
			}
			root, e := tx.LocalHD().GetRoot(c, candidate.Binding.Ref)
			if e != nil {
				return missingCheckpoint(e)
			}
			if candidate.Kind != wallet.LocalHDGenerate {
				return core.ErrIdempotencyConflict
			}
			if root.Creation != candidate {
				return core.ErrStorageFailure
			}
			result["wallet_id"], result["creation_id"] = candidate.Binding.Ref.WalletID, b.Creation
		case m.Backup:
			artifact, e := tx.Management().Artifact(c, b.WalletRef(), b.Operation)
			if e != nil {
				return missingCheckpoint(e)
			}
			sum := artifact.Package.Hash()
			id := hex.EncodeToString(sum[:])
			published, e := tx.Recovery().Package(c, b.WalletRef(), id)
			if e != nil {
				return missingCheckpoint(e)
			}
			if published.Placement.Profile != b.BackupProfile {
				return core.ErrScopeMismatch
			}
			result["package_hash"], result["package"] = id, artifact.Package.Bytes()
		case m.VerifyBackup:
			completed, e := tx.Management().RemoteActionCompleted(c, b.Ref())
			if e != nil || !completed {
				return e
			}
			v, e := tx.LocalHD().GetBackupVerification(c, b.WalletRef())
			if e != nil {
				return missingCheckpoint(e)
			}
			if v.VerificationID != b.VerificationID || v.Creation.CreationID != b.Creation || v.PackageHash != b.PackageHash {
				return nil
			}
			result["verification_id"], result["creation_id"], result["package_hash"] = b.VerificationID, b.Creation, hex.EncodeToString(b.PackageHash[:])
		case identity.ActionWalletUnlock:
			issued, e := tx.Management().RemoteActionCompleted(c, b.Ref())
			if e != nil || !issued {
				return e
			}
			result["lease_issued"] = true
		}
		out.Phase, out.Result = "COMPLETED", result
		return nil
	})
	if e != nil {
		return m.OperationReceipt{}, e
	}
	return out, nil
}
func missingCheckpoint(e error) error {
	if errors.Is(e, core.ErrNotFound) {
		return nil
	}
	return e
}
