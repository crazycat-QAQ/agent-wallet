package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	recovery "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) BackupCheck(ctx context.Context, q m.Request, box []byte) (any, error) {
	d := n.s.d
	b := q.Body
	if b.Action == "wallet.endpoint-check" && len(box) == 0 {
		return n.endpointCheck(ctx, q)
	}
	if b.Action == "wallet.recovery-progress" && len(box) == 0 {
		return n.recoveryProgress(ctx, q)
	}
	if d.BackupChecks == nil {
		return nil, core.ErrStorageUnavailable
	}
	if b.Action == m.BackupList && len(box) == 0 {
		return d.BackupChecks.Run(ctx, q, m.Input{})
	}
	health := b.Action == m.HDHealth || b.Action == m.MPCHealth
	if !health && b.Action != m.VerifyStored && b.Action != m.MPCVerify {
		return nil, core.ErrScopeMismatch
	}
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return nil, e
	}
	action := b.Action
	if !health {
		action += ".sealed"
	}
	pr, e := n.managementOwner(ctx, b, q.Proof, string(b.Operation), h, action, health)
	if e != nil {
		return nil, e
	}
	if health {
		if len(box) != 0 {
			return nil, core.ErrInvalidArgument
		}
		view, e := d.BackupChecks.Run(ctx, q, m.Input{})
		if e != nil {
			return nil, e
		}
		return map[string]any{"query_id": b.Operation, "instance_id": b.Instance, "wallet_id": b.Wallet, "environment": b.Environment, "role": d.Role, "body_hash": hexDigest(h), "package_hash": hexDigest(b.PackageHash), "health": view}, nil
	}
	pin, e := p.SealedRecipient(box)
	if e != nil || pin.Version != d.RecipientVersion || hexDigest(sha256.Sum256(box)) != b.InputID {
		return nil, core.ErrAuthenticationFailed
	}
	prior, e := n.backupCheckReceipt(ctx, b, string(b.Operation), pr, false)
	if e != nil || prior.Phase == "COMPLETED" {
		return prior, e
	}
	info, e := d.ManagementCodec.InputInfoForRole(b, d.Role, pin.Version, pin.KeyID)
	if e != nil {
		return nil, e
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return nil, e
	}
	e = d.OpenInput(ctx, lease, pin, info, box[36:], func(c context.Context, pw, rk secret.SecretBytes) error {
		if pw.Len() != 0 || rk.Len() != 32 {
			return core.ErrInvalidArgument
		}
		_, err := d.BackupChecks.VerifySealed(c, q, m.Input{RecoveryKey: rk})
		return err
	})
	if e != nil {
		return nil, e
	}
	return n.backupCheckReceipt(ctx, b, string(b.Operation), pr, false)
}

func (n *TaskParticipant) backupCheckReceipt(ctx context.Context, b m.Body, query string, p identity.PrincipalContext, progress bool) (m.OperationReceipt, error) {
	d := n.s.d
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return m.OperationReceipt{}, e
	}
	out := m.OperationReceipt{Role: d.Role, Version: 1, Environment: b.Environment, Instance: b.Instance, Query: query, Operation: b.Operation, BodyHash: hexDigest(h), Phase: "UNOBSERVED"}
	e = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, err := d.Authenticate.CurrentOwner(c, tx, p); err != nil {
			return err
		}
		op, err := tx.Operations().Get(c, b.Ref())
		if errors.Is(err, core.ErrNotFound) {
			if progress {
				head, err := tx.Replay().GetOwnerHead(c, b.Instance)
				if err != nil {
					return err
				}
				out.Progress = &m.OperationProgress{ObservedAt: d.Now().UnixMilli(), HeadSequence: wrapperVersion(core.StateVersion(head.Sequence)), HeadHash: hexDigest(head.CommandHash)}
			}
			return nil
		}
		if err != nil {
			return err
		}
		var saved recovery.Verification
		if op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationSucceeded || json.Unmarshal(op.Result, &saved) != nil || saved.Validate() != nil || saved.BodyHash != h || saved.Operation != b.Operation || saved.PackageID != hexDigest(b.PackageHash) {
			return core.ErrIdempotencyConflict
		}
		config := ""
		if b.Action == m.MPCVerify {
			config = hexDigest(b.ConfigID)
			if saved.Identity.Kind != recovery.MPC || saved.Identity.MPC.Config != b.ConfigID || saved.Identity.MPC.Role != d.Role {
				return core.ErrScopeMismatch
			}
		}
		if b.Action == m.VerifyStored && saved.Identity.Kind != recovery.LocalHD {
			return core.ErrScopeMismatch
		}
		out.Phase = "COMPLETED"
		out.Result = map[string]any{"wallet_id": b.Wallet, "package_hash": saved.PackageID, "config_id": config, "state": saved.State, "checked_at": saved.CheckedAt.UnixMilli()}
		return nil
	})
	return out, e
}
