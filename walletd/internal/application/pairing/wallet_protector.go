package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The replay result binds the immutable local password receipt to its signed
// request. Both are committed by the same SQLite transaction.
type changeEvidence struct {
	Body    string `json:"protector_body"`
	Command string `json:"owner_command"`
}

func hexDigest(h identity.MessageDigest) string { return hex.EncodeToString(h[:]) }
func wrapperVersion(v core.StateVersion) string { return strconv.FormatUint(uint64(v), 10) }

func (n *TaskParticipant) managementOwner(ctx context.Context, b m.Body, proof identity.SignedOwnerCommand, query string, h identity.MessageDigest, action identity.APIAction, read bool) (identity.PrincipalContext, error) {
	d := n.s.d
	msg := proof.Message
	rule, ok := action.Permission()
	if !ok || b.Environment != d.Environment || b.Instance != d.Instance || msg.Header.Environment != b.Environment || msg.Header.BodyType != rule.BodyType || msg.Header.BodyHash != h || msg.Header.Resource != b.Resource() || msg.MessageID != query || msg.Request.RequestID != query || msg.Request.IdempotencyKey != query || msg.Expiry <= msg.IssuedAt || msg.Expiry-msg.IssuedAt > 300000 || read && (msg.CommandSequence != 1 || msg.PreviousCommandHash != (identity.MessageDigest{})) {
		return nil, core.ErrScopeMismatch
	}
	pr, e := d.Authenticate.VerifyOwnerCommand(ctx, proof)
	if e != nil {
		return nil, e
	}
	return pr, d.Authorize.Authorize(ctx, pr, action, b.Resource())
}

func (n *TaskParticipant) ProtectorStatus(ctx context.Context, q m.Request) (map[string]any, error) {
	b := q.Body
	if b.Action != "wallet.protector-status" {
		return nil, core.ErrScopeMismatch
	}
	d := n.s.d
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return nil, e
	}
	pr, e := n.managementOwner(ctx, b, q.Proof, string(b.Operation), h, b.Action, true)
	if e != nil {
		return nil, e
	}
	out := map[string]any{"query_id": b.Operation, "instance_id": b.Instance, "role": d.Role, "environment": b.Environment, "wallet_id": b.Wallet}
	e = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := d.Authenticate.CurrentOwner(c, tx, pr); e != nil {
			return e
		}
		_, v, e := tx.WalletKeys().Get(c, b.WalletRef())
		out["current_version"] = wrapperVersion(v)
		return e
	})
	return out, e
}
func (n *TaskParticipant) ProtectorLookup(ctx context.Context, raw []byte, proof identity.SignedOwnerCommand) (m.OperationReceipt, error) {
	d := n.s.d
	b, id, h, progress, e := d.ManagementCodec.DecodeProtectorLookup(raw, d.Role)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	if b.Action != m.ChangeProtector {
		pr, e := n.managementOwner(ctx, b, proof, id, h, "wallet.backup-result", true)
		if e != nil {
			return m.OperationReceipt{}, e
		}
		return n.backupCheckReceipt(ctx, b, id, pr, progress)
	}
	pr, e := n.managementOwner(ctx, b, proof, id, h, "wallet.protector-result", true)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	return n.protectorReceipt(ctx, b, id, pr, progress)
}

func (n *TaskParticipant) protectorReceipt(ctx context.Context, b m.Body, id string, pr identity.PrincipalContext, progress bool) (m.OperationReceipt, error) {
	d := n.s.d
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	scope := secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: b.Instance, WalletID: b.Wallet}
	out := m.OperationReceipt{Version: 1, Environment: b.Environment, Instance: b.Instance, Role: d.Role, Operation: b.Operation, Query: id, BodyHash: hexDigest(h), Phase: "UNOBSERVED"}
	e = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := d.Authenticate.CurrentOwner(c, tx, pr); e != nil {
			return e
		}
		op, e := tx.Operations().Get(c, b.Ref())
		if errors.Is(e, core.ErrNotFound) {
			if !progress {
				return nil
			}
			head, e := tx.Replay().GetOwnerHead(c, b.Instance)
			if e != nil {
				return e
			}
			out.Progress = &m.OperationProgress{ObservedAt: d.Now().UnixMilli(), HeadSequence: strconv.FormatUint(uint64(head.Sequence), 10), HeadHash: hexDigest(head.CommandHash)}
			return nil
		}
		if e != nil {
			return e
		}
		var evidence changeEvidence
		if op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationSucceeded || json.Unmarshal(op.Result, &evidence) != nil || evidence.Body != out.BodyHash || id == string(b.Operation) && evidence.Command != hexDigest(pr.SigningHash()) {
			return core.ErrIdempotencyConflict
		}
		rec, e := tx.PasswordChanges().Get(c, scope, b.Operation)
		if e != nil {
			return e
		}
		_, v, e := tx.WalletKeys().Get(c, b.WalletRef())
		if e != nil {
			return e
		}
		if rec.PreviousVersion != b.ExpectedVersion || v < rec.CredentialVersion {
			return core.ErrStorageFailure
		}
		complete, e := tx.PasswordChanges().CleanupComplete(c, scope, b.Operation)
		if e != nil {
			return e
		}
		cleanup := "PENDING"
		if complete {
			cleanup = "COMPLETE"
		}
		out.Phase = "COMPLETED"
		out.Result = map[string]any{"wallet_id": b.Wallet, "applied_version": wrapperVersion(rec.CredentialVersion), "current_version": wrapperVersion(v), "cleanup": cleanup}
		return nil
	})
	if e == nil {
		_, e = d.ResolvePassword(ctx, scope, b.Operation)
		if out.Phase == "UNOBSERVED" && errors.Is(e, core.ErrNotFound) {
			e = nil
		}
	}
	return out, e
}

func (n *TaskParticipant) ChangeProtector(ctx context.Context, q m.Request, box []byte) (m.OperationReceipt, error) {
	b := q.Body
	d := n.s.d
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil || b.Action != m.ChangeProtector {
		return m.OperationReceipt{}, core.ErrScopeMismatch
	}
	pr, e := n.managementOwner(ctx, b, q.Proof, string(b.Operation), h, b.Action, false)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	pin, e := p.ProtectorRecipient(box)
	if e != nil || pin.Version != d.RecipientVersion || b.InputID != hexDigest(sha256.Sum256(box)) {
		return m.OperationReceipt{}, core.ErrAuthenticationFailed
	}
	prior, e := n.protectorReceipt(ctx, b, string(b.Operation), pr, false)
	if e != nil || prior.Phase == "COMPLETED" {
		return prior, e
	}
	l, e := n.lease(ctx)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	info, e := d.ManagementCodec.InputInfoForRole(b, d.Role, pin.Version, pin.KeyID)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	evidence, e := json.Marshal(changeEvidence{hexDigest(h), hexDigest(pr.SigningHash())})
	if e != nil {
		return m.OperationReceipt{}, e
	}
	commit := func(c context.Context, apply func(storage.TxPorts) error) error {
		res, e := d.Replay.Execute(c, pr, identity.ReplayExecution{OperationID: b.Operation, BodyType: q.Proof.Message.Header.BodyType, BodyHash: h}, func(_ context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
			return evidence, apply(tx)
		})
		if e == nil && !bytes.Equal(res.Operation.Result, evidence) {
			return core.ErrIdempotencyConflict
		}
		return e
	}
	e = d.OpenProtectorInput(ctx, l, pin, info, box[36:], func(c context.Context, old, next secret.SecretBytes) error {
		_, e := d.ChangePassword(c, b.WalletRef(), secret.PasswordChangeRequest{OperationID: b.Operation, OldPassword: old, NewPassword: next}, b.ExpectedVersion, commit)
		return e
	})
	if e != nil {
		if prior, lookupErr := n.protectorReceipt(ctx, b, string(b.Operation), pr, false); lookupErr == nil && prior.Phase == "COMPLETED" {
			return prior, nil
		}
		return m.OperationReceipt{}, e
	}
	return n.protectorReceipt(ctx, b, string(b.Operation), pr, false)
}
