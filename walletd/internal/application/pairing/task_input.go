package pairing

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type OwnerInputOpener func(context.Context, secret.InstanceUnlockLease, p.RecipientRef, []byte, []byte, func(context.Context, secret.SecretBytes, secret.SecretBytes) error) error

func (n *TaskParticipant) inputScope(q p.SignedTask, box []byte, purpose string) (p.RecipientRef, []byte, identity.MessageDigest, error) {
	var zero identity.MessageDigest
	s := n.s
	pin, e := p.SealedRecipient(box)
	if e != nil || pin.Version != s.d.RecipientVersion || s.d.OpenInput == nil {
		return pin, nil, zero, core.ErrScopeMismatch
	}
	t := q.Task
	own := t.Pair.Devices.Local
	if s.d.Role == core.RolePolicy {
		own = t.Pair.Devices.Policy
	}
	if !t.Protected() || own.Role != s.d.Role || own.Instance != s.d.Instance || t.Pair.Environment != s.d.Environment {
		return pin, nil, zero, core.ErrScopeMismatch
	}
	hash, e := s.d.Codec.HashOwnerTask(t)
	if e != nil || q.CheckProofScope(hash) != nil {
		return pin, nil, zero, core.ErrAuthenticationFailed
	}
	base := hash
	if purpose == p.SubmitInput && t.Sealed() {
		local := t.Deliveries.For(s.d.Role)
		if local.Recipient != pin || local.CipherHash != sha256.Sum256(box) {
			return pin, nil, zero, core.ErrAuthenticationFailed
		}
		draft := t
		draft.Deliveries = p.TaskDeliveries{}
		base, e = s.d.Codec.HashOwnerTask(draft)
		if e != nil {
			return pin, nil, zero, e
		}
	}
	info, e := p.InputInfo(t, s.d.Role, pin, purpose, base)
	return pin, info, hash, e
}

func (n *TaskParticipant) ReceiveInput(ctx context.Context, q p.SignedTask, box []byte) (out p.TaskRecord, err error) {
	c := storage.PeerAdmission(ctx)
	s := n.s
	pin, info, _, e := n.inputScope(q, box, p.SubmitInput)
	if e != nil {
		return out, e
	}
	e = s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		call := tx.Context()
		if e := s.verifyTaskOwner(call, tx, q.Proof); e != nil {
			return e
		}
		old, e := tx.OwnerTasks().Get(call, s.d.Instance, q.Task.ID)
		if e == nil {
			if old.SignedTask != q {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if now < q.Task.IssuedAt || now >= q.Task.ExpiresAt {
			return core.ErrAuthenticationExpired
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	l, e := n.lease(c)
	if e != nil {
		return out, e
	}
	e = s.d.OpenInput(c, l, pin, info, box[36:], func(c context.Context, pw, rk secret.SecretBytes) error {
		if s.d.Keygen == nil || pw.Len() == 0 {
			return core.ErrAuthorizationUnavailable
		}
		if e := s.d.Keygen.CheckInput(q.Task, pw, rk); e != nil {
			return e
		}
		row, e := s.submitAfterOwnerCheck(c, l, q)
		if e != nil {
			return e
		}
		if e = s.d.Keygen.Provision(c, l, row, pw, rk); e != nil {
			return e
		}
		out = row
		return nil
	})
	if e != nil {
		return p.TaskRecord{}, e
	}
	return out, nil
}
