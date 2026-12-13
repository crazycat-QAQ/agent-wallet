package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	rm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type RefreshBackend interface {
	CheckKey(storage.TxPorts, core.WalletRef, identity.MessageDigest, string) error
	CheckFile(context.Context, core.WalletRef, m.RefreshStatement) error
	Protocol(*TaskParticipant, storage.RefreshOperation) (mpc.Protocol, error)
	Backup(context.Context, *TaskParticipant, storage.RefreshOperation, storage.ConfigCandidate, secret.SecretBytes) (rm.Metadata, error)
	Drain(context.Context, core.WalletRef) error
}

func (n *TaskParticipant) RefreshOperation(ctx context.Context, id string) (v storage.RefreshOperation, e error) {
	e = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		v, e = tx.Refresh().Get(tx.Context(), id)
		if e != nil {
			return e
		}
		return n.checkRefresh(tx, v, false)
	})
	return
}
func (n *TaskParticipant) PendingRefresh(ctx context.Context, after string, pageSize int) (ids []string, e error) {
	e = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		ids, e = tx.Refresh().Pending(tx.Context(), after, pageSize)
		return e
	})
	return
}
func (n *TaskParticipant) checkRefresh(tx storage.TxPorts, v storage.RefreshOperation, fresh bool) error {
	s := n.s
	c := tx.Context()
	d := v.Descriptor
	q := v.Grant
	b := q.Body
	msg := q.Proof.Message
	if b.Action == peer.ReplaceLocal {
		x, e := tx.DeviceRecovery().Replacement(c, core.WalletRef{InstanceID: s.d.Instance, WalletID: b.WalletID})
		if e != nil || x.Session != d.Scope.SessionID {
			return core.ErrScopeMismatch
		}
		return n.checkReplacement(c, tx, v, x.Intent, fresh)
	}
	intent, e := m.ParseRefreshIntent(b.Payload)
	if e != nil {
		return e
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return e
	}
	if q.Proof.Validate() != nil || b.Action != peer.RefreshWallet || len(b.Possession) != 64 || b.OperationID != core.OperationID(d.Scope.SessionID) || d.Scope.Operation.Kind != m.Refresh || d.Scope.Operation.RefreshSessionID != d.Scope.SessionID || msg.IssuedAt != d.CreatedAt || msg.Expiry != d.ExpiresAt || b.WalletID != d.Scope.WalletID || b.Environment != d.Scope.Environment || b.Instance != d.Local.Device.Instance || b.Version != d.Scope.WalletBindingVersion || intent.Binding != d.Scope.WalletBindingHash || hex.EncodeToString(intent.Current[:]) != d.Scope.Operation.OldActiveConfigID || d.Scope.Operation.OwnerCommandHash != hash || msg.Header.BodyHash != hash || msg.Header.Environment != d.Scope.Environment || msg.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID}) || msg.Header.BodyType != "mpc.wallet.refresh.v1" || msg.MessageID != string(b.OperationID) || msg.Request.RequestID != msg.MessageID || msg.Request.IdempotencyKey != msg.MessageID || msg.CommandSequence != 1 || msg.PreviousCommandHash != (identity.MessageDigest{}) {
		return core.ErrScopeMismatch
	}
	if e = s.verifyTaskOwner(c, tx, q.Proof); e != nil {
		return e
	}
	if e = s.CheckMPCBinding(c, tx, b.PairingID, d); e != nil {
		return e
	}
	if fresh {
		return d.ValidateAt(identity.MessageTime(s.d.Now().UnixMilli()))
	}
	return nil
}
func (n *TaskParticipant) SubmitRefresh(ctx context.Context, q peer.OwnerRequest, box []byte) (peer.Result, error) {
	ctx = storage.PeerAdmission(ctx)
	var out peer.Result
	b := q.Body
	intent, e := m.ParseRefreshIntent(b.Payload)
	if e != nil {
		return out, e
	}
	if n.s.d.Refresh == nil || !m.ValidSessionID(string(b.OperationID)) || len(b.Possession) != 64 {
		return out, core.ErrInvalidArgument
	}
	digest := sha256.Sum256(box)
	pin, e := p.SealedRecipient(box)
	offset := 0
	if n.s.d.Role == core.RolePolicy {
		offset = 32
	}
	if e != nil || pin.Version != n.s.d.RecipientVersion || !bytes.Equal(digest[:], b.Possession[offset:offset+32]) {
		return out, core.ErrAuthenticationFailed
	}
	hash, e := n.s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	// Authenticate the complete grant before opening the role-specific input.
	// Reject a wrong key before taking a durable wallet lock or starting Taurus.
	if q.Proof.Message.Header.BodyHash != hash || q.Proof.Message.Header.BodyType != "mpc.wallet.refresh.v1" {
		return out, core.ErrAuthenticationFailed
	}
	if e := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return n.s.verifyTaskOwner(tx.Context(), tx, q.Proof) }); e != nil {
		return out, e
	}
	draft := b
	draft.Possession = nil
	draftHash, e := n.s.d.PeerCodec.HashPeerCommand(draft)
	if e != nil {
		return out, e
	}
	info, e := peer.RefreshInputInfo(draftHash, n.s.d.Role, pin)
	if e != nil {
		return out, e
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return out, e
	}
	var keyID [32]byte
	e = n.s.d.OpenInput(ctx, lease, pin, info, box[36:], func(c context.Context, pwd, rk secret.SecretBytes) error {
		if pwd.Len() != 0 {
			return core.ErrInvalidArgument
		}
		return rk.Use(func(raw []byte) error { var e error; keyID, e = wallet.RawRecoveryID(raw); return e })
	})
	if e != nil {
		return out, e
	}
	var v storage.RefreshOperation
	var done bool
	e = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		prior, e := tx.Refresh().Get(c, string(b.OperationID))
		if e == nil {
			if prior.Descriptor.Scope.Operation.OwnerCommandHash != hash || prior.Grant.Proof != q.Proof {
				return core.ErrIdempotencyConflict
			}
			v = prior
			done = v.Statements[5].Step == 6
			return n.checkRefresh(tx, v, false)
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		ref := core.WalletRef{InstanceID: n.s.d.Instance, WalletID: b.WalletID}
		if e := n.s.d.CheckConfigLease(tx, ref, intent.Current); e != nil {
			return e
		}
		root, active, e := n.s.currentSource(c, tx, ref)
		if e != nil {
			return e
		}
		if active.Config != intent.Current {
			return core.ErrScopeMismatch
		}
		if intent.Source != intent.Current {
			if _, _, e = tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: intent.Source}); e != nil {
				return e
			}
		}
		creation := core.OperationID(root.Descriptor.Scope.Operation.WalletCreationID)
		if root.Descriptor.Scope.Operation.Kind == m.Refresh {
			old, e := tx.Refresh().Get(c, root.Descriptor.Scope.SessionID)
			if e != nil {
				return e
			}
			creation = old.Creation
		}
		d := root.Descriptor
		d.CreatedAt = q.Proof.Message.IssuedAt
		d.ExpiresAt = q.Proof.Message.Expiry
		d.Scope.SessionID = string(b.OperationID)
		d.Scope.Operation = m.OperationContext{Kind: m.Refresh, RefreshSessionID: d.Scope.SessionID, OldActiveConfigID: hex.EncodeToString(intent.Current[:]), OwnerCommandHash: hash}
		v = storage.RefreshOperation{Grant: q, Descriptor: d, Creation: creation}
		meta, e := tx.Recovery().Package(c, ref, hex.EncodeToString(active.Backup[:]))
		if e != nil {
			return e
		}
		if meta.Identity.MPC.Protection != p.RawBackupProtection(keyID) {
			return core.ErrAuthenticationFailed
		}
		if meta.Placement.Profile != "" && intent.Destinations == (core.BackupDestinations{}) {
			return core.ErrScopeMismatch
		}
		if meta.Identity.MPC.Config != intent.Current || meta.Identity.MPC.Role != n.s.d.Role {
			return core.ErrScopeMismatch
		}
		if e = n.checkRefresh(tx, v, true); e != nil {
			return e
		}
		if _, e = tx.MPCSessions().Create(c, d, d.ExpiresAt); e != nil {
			return e
		}
		return tx.Refresh().Create(c, v)
	})
	if e != nil {
		return out, e
	}
	if !done {
		n.s.refreshInputs.Store(string(b.OperationID), bytes.Clone(box))
	}
	state := "REFRESH_PREPARING"
	if done {
		state = "ACTIVE"
	} else if v.Statements[2].Step != 0 {
		state = "REFRESH_RECOVERY_REQUIRED"
	}
	return peer.Result{State: state, Hash: string(b.OperationID)}, nil
}
func (n *TaskParticipant) UseRefreshInput(ctx context.Context, v storage.RefreshOperation, use func(context.Context, secret.SecretBytes) error) error {
	id := v.Descriptor.Scope.SessionID
	box, ok := n.s.refreshInputs.Load(id)
	if !ok {
		return core.ErrAuthorizationUnavailable
	}
	raw := box.([]byte)
	pin, e := p.SealedRecipient(raw)
	if e != nil {
		return e
	}
	draft := v.Grant.Body
	draft.Possession = nil
	hash, e := n.s.d.PeerCodec.HashPeerCommand(draft)
	if e != nil {
		return e
	}
	info, e := peer.RefreshInputInfo(hash, n.s.d.Role, pin)
	if e != nil {
		return e
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return e
	}
	return n.s.d.OpenInput(ctx, lease, pin, info, raw[36:], func(c context.Context, pwd, rk secret.SecretBytes) error {
		if pwd.Len() != 0 || rk.Len() != 32 {
			return core.ErrInvalidArgument
		}
		return use(c, rk)
	})
}
func (n *TaskParticipant) RefreshAlgorithm(ctx context.Context, v storage.RefreshOperation) (mpc.Protocol, error) {
	return n.s.d.Refresh.Protocol(n, v)
}
func (n *TaskParticipant) RefreshAuthorize(c context.Context, d m.Descriptor) error {
	return n.s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error { return n.AuthorizeMPC(tx.Context(), tx, d) })
}

// RefreshOperation has already authenticated this descriptor and its Owner grant.
// Route to the peers bound to this generation, including after device replacement.
func (n *TaskParticipant) RefreshTask(ctx context.Context, v storage.RefreshOperation) (p.TaskRecord, error) {
	if e := ctx.Err(); e != nil {
		return p.TaskRecord{}, e
	}
	d := v.Descriptor
	var row p.TaskRecord
	row.Task.ID = v.Creation
	row.Task.Pair = p.Authorization{Environment: d.Scope.Environment, PairingID: v.Grant.Body.PairingID, Devices: p.Devices{Local: d.Local.Device, Policy: d.Policy.Device}}
	return row, nil
}
func (n *TaskParticipant) RefreshStatement(ctx context.Context, id string, step int, in *m.RefreshStatement) (m.RefreshStatement, error) {
	var zero m.RefreshStatement
	v, e := n.RefreshOperation(ctx, id)
	if e != nil {
		return zero, e
	}
	if step < 1 || step > 6 {
		return zero, core.ErrInvalidArgument
	}
	if old := v.Statements[step-1]; old.Step != 0 {
		if in != nil && old != *in {
			return zero, core.ErrIdempotencyConflict
		}
		return old, nil
	}
	own := (step%2 == 1) == (n.s.d.Role == core.RoleLocal)
	if own != (in == nil) {
		return zero, core.ErrScopeMismatch
	}
	if step > 2 && (v.Statements[step-2].Step != step-1 || v.Statements[0].Step != 1 || v.Statements[1].Step != 2) {
		return zero, core.ErrInvalidTransition
	}
	var cand storage.ConfigCandidate
	var r m.Record
	e = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		x, e := tx.MPCSessions().Get(c, id)
		if e != nil {
			return e
		}
		r = x.Record
		if r.State != m.Completed && r.State != m.Unknown {
			return core.ErrInvalidTransition
		}
		cand, e = tx.MPCConfigs().RefreshCandidate(c, id)
		return e
	})
	if e != nil {
		return zero, e
	}
	var st m.RefreshStatement
	var meta rm.Metadata
	if in != nil {
		st = *in
		if st.Step != step {
			return zero, core.ErrScopeMismatch
		}
	} else {
		if step <= 2 {
			if v.Grant.Body.Action == peer.ReplaceLocal {
				meta, e = n.s.d.Refresh.Backup(ctx, n, v, cand, secret.SecretBytes{})
			} else {
				e = n.UseRefreshInput(ctx, v, func(c context.Context, key secret.SecretBytes) error {
					var x error
					meta, x = n.s.d.Refresh.Backup(c, n, v, cand, key)
					return x
				})
			}
			if e != nil {
				return zero, e
			}
			h, e := hex.DecodeString(meta.ID)
			if e != nil || len(h) != 32 {
				return zero, core.ErrScopeMismatch
			}
			st = m.RefreshStatement{Placement: meta.Placement.Commitment(), Step: step, Config: cand.ConfigID, Envelope: cand.EnvelopeHash, Root: cand.RootPublic, Chain: cand.ChainHash, Package: [32]byte(h)}
		} else {
			st = v.Statements[(step+1)%2]
			st.Step = step
			st.Prior = v.Statements[step-2].Digest()
			st.Other = v.Statements[0].Digest()
		}
		st.CheckedAt = identity.MessageTime(n.s.d.Now().UnixMilli())
		msg, e := st.Message(r)
		if e != nil {
			return zero, e
		}
		h, e := n.device(ctx)
		if e != nil {
			return zero, e
		}
		defer h.Destroy()
		st.Proof, e = h.SignPeerEnvelope(ctx, msg)
		if e != nil {
			return zero, e
		}
	}
	if own && (step == m.RefreshReceipt || step == m.RefreshAck) {
		ref := core.WalletRef{InstanceID: n.s.d.Instance, WalletID: v.Descriptor.Scope.WalletID}
		if e = n.s.d.Refresh.CheckFile(ctx, ref, st); e != nil {
			return zero, e
		}
		if e = n.s.d.Refresh.Drain(ctx, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: v.Descriptor.Scope.WalletID}); e != nil {
			return zero, e
		}
	}
	e = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := n.checkRefresh(tx, v, false); e != nil {
			return e
		}
		if own && step <= 2 {
			if e := tx.Recovery().PutPackage(tx.Context(), meta); e != nil {
				return e
			}
		}
		return tx.Refresh().Append(tx.Context(), id, st)
	})
	if e != nil {
		return zero, e
	}
	if step == 6 {
		if v.Grant.Body.Action == peer.ReplaceLocal {
			n.s.d.Refresh.(ReplaceBackend).CloseReplacement(id)
		}
		n.s.refreshInputs.Delete(id)
	}
	return st, nil
}

// CanOpenRefresh is a cheap preflight before either side consumes the opening
// CAS. After restart Owner can redeliver the original box and renew a lease.
func (n *TaskParticipant) CanOpenRefresh(c context.Context, v storage.RefreshOperation) error {
	if v.Grant.Body.Action == peer.ReplaceLocal {
		if !n.s.d.Refresh.(ReplaceBackend).Available(v.Descriptor.Scope.SessionID) {
			return core.ErrWalletLocked
		}
		return n.RefreshAuthorize(c, v.Descriptor)
	}
	if _, ok := n.s.refreshInputs.Load(v.Descriptor.Scope.SessionID); !ok {
		return core.ErrAuthorizationUnavailable
	}
	i, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
	if e != nil {
		return e
	}
	return n.s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		if e := n.checkRefresh(tx, v, true); e != nil {
			return e
		}
		if n.s.d.Refresh == nil {
			return core.ErrAuthorizationUnavailable
		}
		return n.s.d.Refresh.CheckKey(tx, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: v.Descriptor.Scope.WalletID}, i.Current, v.Descriptor.Scope.SessionID)
	})
}

func (s *Sessions) inspectRefresh(c context.Context, q peer.OwnerRequest) (out peer.Result, err error) {
	b := q.Body
	if b.Validate() != nil || b.Instance != s.d.Instance || b.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(b.OperationID) {
		return out, core.ErrScopeMismatch
	}
	h, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	p, e := s.ownerFor(c, q.Proof, "mpc.refresh.inspect", h, identity.MessageResource{Kind: identity.ResourceWallet, WalletID: b.WalletID, InstanceID: b.Instance})
	if e != nil {
		return out, e
	}
	err = s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, p); e != nil {
			return e
		}
		ref := core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}
		if string(b.Payload) == "active" {
			src, mat, e := s.currentSource(c, tx, ref)
			if e != nil {
				return e
			}
			if e = s.CheckMPCBinding(c, tx, b.PairingID, src.Descriptor); e != nil {
				return e
			}
			if src.Descriptor.Scope.WalletBindingVersion != b.Version {
				return core.ErrScopeMismatch
			}
			if e = s.d.CheckConfigLease(tx, ref, mat.Config); e != nil {
				return e
			}
			raw, e := json.Marshal(map[string]string{"config": hexDigest(mat.Config), "binding": hexDigest(src.Descriptor.Scope.WalletBindingHash), "backup": hexDigest(mat.Backup), "root": hex.EncodeToString(mat.Public.Root[:]), "chain": hex.EncodeToString(mat.Public.Chain[:])})
			if e != nil {
				return e
			}
			out = peer.Result{State: "ACTIVE", Version: b.Version, Hash: string(b.OperationID), Payload: raw}
			return nil
		}
		v, e := tx.Refresh().Get(c, string(b.Payload))
		if e != nil {
			return e
		}
		if v.Grant.Body.WalletID != b.WalletID || v.Grant.Body.Version != b.Version || v.Grant.Body.PairingID != b.PairingID {
			return core.ErrScopeMismatch
		}
		_, mat, e := tx.MPCConfigs().ActiveSource(c, core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID})
		if e != nil {
			return e
		}
		state := "REFRESH_PREPARING"
		if v.Statements[2].Step != 0 {
			state = "REFRESH_RECOVERY_REQUIRED"
		}
		if v.Statements[5].Step != 0 {
			state = "ACTIVE"
		}
		rec, e := tx.MPCSessions().Get(c, string(b.Payload))
		if e != nil {
			return e
		}
		raw, e := json.Marshal(struct {
			Descriptor identity.MessageDigest
			Active     identity.MessageDigest
			Statements [6]m.RefreshStatement
		}{rec.Record.DescriptorHash, mat.Config, v.Statements})
		if e != nil {
			return e
		}
		out = peer.Result{State: state, Version: b.Version, Hash: string(b.Payload), Payload: raw}
		return nil
	})
	return
}
