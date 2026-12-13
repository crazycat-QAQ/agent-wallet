package pairing

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Observations can outlive a start grant. Require this node's current signed
// binding and protected creation before exchanging any disposition evidence.
func (n *TaskParticipant) stopped(ctx context.Context, tx storage.TxPorts, id core.OperationID) (p.TaskRecord, m.Record, error) {
	s := n.s
	r, e := tx.OwnerTasks().Get(ctx, s.d.Instance, id)
	if e != nil {
		return r, m.Record{}, e
	}
	if !r.Task.Protected() || r.Phase != p.TaskWalletConfirmed || r.SessionID == "" {
		return r, m.Record{}, core.ErrInvalidTransition
	}
	old, e := tx.MPCSessions().Get(ctx, r.SessionID)
	if e != nil {
		return r, m.Record{}, e
	}
	d := old.Record.Descriptor
	if old.Record.State != m.Unknown && old.Record.State != m.Aborted && !(s.d.Role == core.RolePolicy && (old.Record.State == m.Created || old.Record.State == m.Opening || old.Record.State == m.Authenticated)) {
		return r, m.Record{}, core.ErrInvalidTransition
	}
	if d.Scope.Operation.WalletCreationID != string(id) || d.Scope.WalletID != r.Task.Wallet.WalletID {
		return r, m.Record{}, core.ErrScopeMismatch
	}
	if e = s.CheckMPCBinding(ctx, tx, r.Task.Pair.PairingID, d); e != nil {
		return r, m.Record{}, e
	}
	return r, old.Record, nil
}
func (n *TaskParticipant) StoppedTask(ctx context.Context, id core.OperationID) (row p.TaskRecord, r m.Record, err error) {
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { var e error; row, r, e = n.stopped(tx.Context(), tx, id); return e })
	return
}
func (n *TaskParticipant) dispositionCheck(ctx context.Context, tx storage.TxPorts, id core.OperationID, r m.Record) error {
	_, cur, e := n.stopped(ctx, tx, id)
	if e != nil {
		return e
	}
	if cur != r {
		return core.ErrVersionConflict
	}
	return tx.MPCConfigs().NoResult(ctx, r)
}

// Return the already signed nomination on replay, including its exact timestamp.
func (n *TaskParticipant) Nominate(ctx context.Context, r m.Record, next string) (out storage.ConfigDisposition, err error) {
	id := core.OperationID(r.Descriptor.Scope.Operation.WalletCreationID)
	role := n.s.d.Role
	h, e := n.device(ctx)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.dispositionCheck(c, tx, id, r); e != nil {
			return e
		}
		var e error
		out, e = tx.MPCConfigs().Disposition(c, r, role)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	if err != nil {
		return out, err
	}
	if out.Nomination.NextID != "" {
		if role == core.RolePolicy && out.Nomination.NextID != next {
			return out, core.ErrIdempotencyConflict
		}
		return out, nil
	}
	nomination := peer.KeygenNomination{PreviousID: r.Descriptor.Scope.SessionID, NextID: next, PreviousDescriptor: r.DescriptorHash, CreationID: string(id)}
	hash, e := nomination.Hash()
	if e != nil {
		return out, e
	}
	msg, e := m.KeygenRetirementMessage(r, role, hash, identity.MessageTime(n.s.d.Now().UnixMilli()))
	if e != nil {
		return out, e
	}
	proof, e := h.SignPeerEnvelope(ctx, msg)
	if e != nil {
		return out, e
	}
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.s.deviceCurrent(c, tx, h.Identity()); e != nil {
			return e
		}
		if e := n.dispositionCheck(c, tx, id, r); e != nil {
			return e
		}
		var e error
		out, e = tx.MPCConfigs().SaveDisposition(c, r, role, storage.ConfigDisposition{Nomination: nomination, Proof: proof})
		return e
	})
	return
}
func (n *TaskParticipant) AcceptDisposition(ctx context.Context, r m.Record, v storage.ConfigDisposition) error {
	id := core.OperationID(r.Descriptor.Scope.Operation.WalletCreationID)
	role := core.RoleLocal
	if n.s.d.Role == core.RoleLocal {
		role = core.RolePolicy
	}
	return n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.dispositionCheck(c, tx, id, r); e != nil {
			return e
		}
		if _, e := tx.MPCConfigs().SaveDisposition(c, r, role, v); e != nil {
			return e
		}
		return n.s.PublishKeygenRetryReady(c, tx, r)
	})
}

func (n *TaskParticipant) CheckDisposition(ctx context.Context, r m.Record, v storage.ConfigDisposition) error {
	id := r.Descriptor.Scope.SessionID
	prop := v.Nomination
	h, e := prop.Hash()
	if e != nil || prop.PreviousID != id || prop.PreviousDescriptor != r.DescriptorHash || prop.CreationID != r.Descriptor.Scope.Operation.WalletCreationID {
		return core.ErrScopeMismatch
	}
	party := r.Descriptor.Local
	if n.s.d.Role == core.RoleLocal {
		party = r.Descriptor.Policy
	}
	if e = m.CheckKeygenRetirement(r, party.Device.Role, v.Proof, h, identity.MessageTime(n.s.d.Now().UnixMilli())); e != nil {
		return e
	}
	return n.s.d.Signatures.VerifyPeerEnvelope(ctx, party.Device.Key.PublicKey, v.Proof)
}

// A recovered coordinator may probe B while an old opening is still in flight.
// Persist the pre-start stop before reporting NO_START. A stale WS cannot then
// slip into RUNNING between the probe and the normal bilateral opening fence.
func (n *TaskParticipant) StopProbedOpening(ctx context.Context, id core.OperationID, sid string) error {
	if n.s.d.Role != core.RolePolicy {
		return core.ErrAuthorizationDenied
	}
	return n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		_, r, e := n.stopped(c, tx, id)
		if e != nil {
			return e
		}
		if r.Descriptor.Scope.SessionID != sid {
			return core.ErrScopeMismatch
		}
		if r.State == m.Unknown || r.State == m.Aborted {
			return nil
		}
		next, e := r.Advance(m.Unknown, m.DeliveryUnknown, identity.MessageDigest{}, identity.MessageTime(n.s.d.Now().UnixMilli()))
		if e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(c, r, next)
	})
}
