package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	sm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Each operation borrows the node's live lease. No session or task carries
// a transferable unlock capability, and no write trusts the remote task view.
type TaskParticipant struct {
	s     *Sessions
	lease func(context.Context) (secret.InstanceUnlockLease, error)
}

func NewTaskParticipant(s *Sessions, lease func(context.Context) (secret.InstanceUnlockLease, error)) *TaskParticipant {
	return &TaskParticipant{s: s, lease: lease}
}
func (s *Service) TaskParticipant() *TaskParticipant {
	return NewTaskParticipant(s.d.Sessions, s.mpcLease)
}

func (n *TaskParticipant) Keygen() ProtectedKeygen { return n.s.d.Keygen }
func (n *TaskParticipant) device(ctx context.Context) (identity.DeviceKeyHandle, error) {
	lease, e := n.lease(ctx)
	if e != nil {
		return nil, e
	}
	return n.s.device(ctx, lease)
}
func (n *TaskParticipant) Task(ctx context.Context, id core.OperationID) (out p.TaskRecord, err error) {
	h, e := n.device(ctx)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var x error
		out, x = tx.OwnerTasks().Get(tx.Context(), n.s.d.Instance, id)
		if x != nil {
			return x
		}
		_, out.ValidUntil, x = n.s.taskWindow(tx.Context(), tx, out)
		if x != nil {
			return x
		}
		if x = n.s.taskCurrent(tx.Context(), tx, out, h.Identity()); x != nil {
			return x
		}
		a, x := n.s.approval(tx.Context(), tx, out.Task.Pair.PairingID, h.Identity())
		if x != nil {
			return x
		}
		if a != out.Task.Pair {
			return core.ErrScopeMismatch
		}
		return nil
	})
	return
}

func (n *TaskParticipant) stepCheck(ctx context.Context, tx storage.TxPorts, r p.TaskRecord, phase p.TaskPhase, h identity.DeviceKeyHandle) error {
	s := n.s
	t := r.Task
	if e := s.taskCurrent(ctx, tx, r, h.Identity()); e != nil {
		return e
	}
	auth, e := s.approval(ctx, tx, t.Pair.PairingID, h.Identity())
	if e != nil || auth != t.Pair {
		return core.ErrAuthorizationDenied
	}
	binding, _, e := s.instanceDeclaration(t.Pair)
	if e != nil {
		return e
	}
	pr, e := tx.Peering().Get(ctx, s.d.Instance, peer.InstanceBinding, t.Pair.PairingID)
	if errors.Is(e, core.ErrNotFound) && phase == p.TaskPeerConfirmed && t.EstablishPair {
		return s.uniqueInstance(ctx, tx, t.Pair)
	}
	if e != nil {
		return e
	}
	var ps instanceState
	if pr.Body.State != "ACTIVE" || json.Unmarshal(pr.Body.Payload, &ps) != nil || ps.Binding != binding {
		return core.ErrAuthorizationDenied
	}
	if phase == p.TaskPeerConfirmed {
		return nil
	}
	if phase != p.TaskWalletConfirmed || r.Phase == p.TaskAuthorized {
		return core.ErrInvalidTransition
	}
	w := t.Wallet
	wr, e := tx.Peering().Get(ctx, s.d.Instance, peer.WalletBinding, string(w.WalletID))
	if errors.Is(e, core.ErrNotFound) && t.Kind != p.KeygenOnly {
		if _, x := tx.Wallets().Get(ctx, core.WalletRef{InstanceID: s.d.Instance, WalletID: w.WalletID}); !errors.Is(x, core.ErrNotFound) {
			if x != nil {
				return x
			}
			return core.ErrAlreadyExists
		}
		rows, x := peerRecords(ctx, tx.Peering(), s.d.Instance, peer.WalletBinding)
		if x != nil {
			return x
		}
		for _, other := range rows {
			var st walletState
			if json.Unmarshal(other.Body.Payload, &st) != nil {
				return core.ErrStorageFailure
			}
			if st.Binding.KeyRef == w.KeyRef {
				return core.ErrAlreadyExists
			}
		}
		return nil
	}
	if e != nil {
		return e
	}
	var ws walletState
	if wr.Body.State != "ACTIVE" || wr.Body.PairingID != t.Pair.PairingID || json.Unmarshal(wr.Body.Payload, &ws) != nil || ws.Binding != w {
		return core.ErrAuthorizationDenied
	}
	if t.Kind != p.KeygenOnly && wr.Body.SourceHash != r.Proof.Message.Header.BodyHash {
		return core.ErrScopeMismatch
	}
	return nil
}

// A offers an attested declaration; B replies only after committing its local
// binding. A can resend on a new connection without creating a second binding.
func (n *TaskParticipant) BindingStep(ctx context.Context, id core.OperationID, phase p.TaskPhase, remote []byte) ([]byte, error) {
	s := n.s
	r, e := n.Task(ctx, id)
	if e != nil {
		return nil, e
	}
	h, e := n.device(ctx)
	if e != nil {
		return nil, e
	}
	defer h.Destroy()
	if phase != p.TaskPeerConfirmed && phase != p.TaskWalletConfirmed {
		return nil, core.ErrInvalidArgument
	}
	policy := s.d.Role == core.RolePolicy
	if policy && len(remote) == 0 {
		return nil, core.ErrAuthenticationFailed
	}
	t := r.Task
	hash := r.Proof.Message.Header.BodyHash
	// Equal task bodies at two installations with different Owner roots must
	// never establish a pair. Bind the exact verified signed grant at both ends.
	approval := append([]byte(nil), r.ProofHash[:]...)
	if r.Renewal != nil {
		approval = append(approval, r.Renewal.SigningHash[:]...)
	}
	if len(remote) != 0 {
		proof, x := s.verifyRemoteRecord(ctx, t.Pair, remote, peer.PairRuntime, string(t.ID))
		if x != nil {
			return nil, x
		}
		want := "ACCEPT_" + string(phase)
		if policy {
			want = "OFFER_" + string(phase)
		}
		if proof.Body.State != want || proof.Body.SourceHash != hash || !bytes.Equal(proof.Body.Payload, approval) {
			return nil, core.ErrScopeMismatch
		}
	}
	advanced := false
	var effect *recordEffect
	if len(remote) != 0 {
		var next recordEffect
		if phase == p.TaskPeerConfirmed {
			next, e = s.prepareInstanceRecord(ctx, h, t.Pair, "ACTIVE", remote, hash, string(id))
		} else {
			next, e = s.prepareWalletRecord(ctx, h, walletState{Binding: t.Wallet, OwnerProof: r.Proof, AuthorityInstance: t.Pair.Devices.Local.Instance}, t.Pair.PairingID, "ACTIVE", remote, hash, string(id))
		}
		if e != nil {
			return nil, e
		}
		effect = &next
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		cur, x := tx.OwnerTasks().Get(c, s.d.Instance, id)
		if x != nil {
			return x
		}
		if cur.ProofHash != r.ProofHash || (cur.Renewal == nil) != (r.Renewal == nil) || cur.Renewal != nil && cur.Renewal.SigningHash != r.Renewal.SigningHash {
			return core.ErrVersionConflict
		}
		if x = n.stepCheck(c, tx, cur, phase, h); x != nil {
			return x
		}
		if effect == nil {
			return nil
		}
		_, x = tx.Peering().Get(c, s.d.Instance, effect.Head.Kind, effect.Head.ID)
		if errors.Is(x, core.ErrNotFound) {
			if x = tx.Peering().Append(c, effect.Head, effect.Record); x != nil {
				return x
			}
			if phase == p.TaskWalletConfirmed {
				ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: t.Wallet.WalletID}
				now := s.d.Now().UTC()
				if x = tx.Wallets().Create(c, sm.WalletMetadata{Ref: ref, Mode: core.WalletMPC2of2, State: core.WalletCreatePending, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}); x != nil {
					return x
				}
				if _, x = tx.Peering().LockWallet(c, ref, 1, now); x != nil {
					return x
				}
			}
		} else if x != nil {
			return x
		}
		if cur.Phase == p.TaskWalletConfirmed {
			return nil
		}
		advanced = cur.Phase != phase
		return tx.OwnerTasks().Advance(c, s.d.Instance, id, phase)
	})
	if e != nil {
		return nil, e
	}
	if advanced {
		s.keygenProgress(id, string(phase))
	}
	state := "OFFER_" + string(phase)
	if policy {
		state = "ACCEPT_" + string(phase)
	}
	rec, e := s.signRecord(ctx, h, peer.Head{Instance: s.d.Instance, Kind: peer.PairRuntime, ID: string(id)}, t.Pair.PairingID, state, approval, hash, string(id))
	if e != nil {
		return nil, e
	}
	return encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, rec)
}

func (n *TaskParticipant) descriptor(t p.OwnerTask, sid string, hash identity.MessageDigest) (m.Descriptor, error) {
	w := t.Wallet
	bh, e := n.s.d.Codec.HashWalletBinding(w)
	if e != nil {
		return m.Descriptor{}, e
	}
	d := m.Descriptor{Scope: m.Scope{ProtocolVersion: 1, ProtocolID: w.ProtocolID, Environment: w.Environment, WalletID: w.WalletID, KeyRef: w.KeyRef, SessionID: sid, WalletBindingHash: bh, WalletBindingVersion: w.Version, ParticipantSet: w.ParticipantSet, Operation: m.OperationContext{Kind: m.Keygen, WalletCreationID: string(t.ID), OwnerCommandHash: hash}}, Local: m.Participant{Device: w.Devices.Local, PartyID: w.LocalPartyID}, Policy: m.Participant{Device: w.Devices.Policy, PartyID: w.PolicyPartyID}, Coordinator: w.Devices.Local.Instance, CreatedAt: t.IssuedAt, ExpiresAt: t.ExpiresAt}
	return d, d.ValidateForBinding(w, bh)
}
func (n *TaskParticipant) Stage(ctx context.Context, id core.OperationID, sid string) (out m.Record, err error) {
	r, e := n.Task(ctx, id)
	if e != nil {
		return out, e
	}
	if r.Phase != p.TaskWalletConfirmed || r.Task.Kind == p.WalletBind {
		return out, core.ErrAuthorizationDenied
	}
	created := false
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := tx.OwnerTasks().AssignSession(c, n.s.d.Instance, id, sid); e != nil {
			return e
		}
		d, e := n.descriptor(r.Task, sid, r.ProofHash)
		if e != nil {
			return e
		}
		if r.Renewal != nil {
			d.CreatedAt, d.ExpiresAt = r.Renewal.From, r.Renewal.Until
			if r.SessionID == "" && sid != r.Renewal.NextID {
				return core.ErrAuthorizationDenied
			}
		}
		old, lookup := tx.MPCSessions().Get(c, sid)
		if lookup == nil {
			d = old.Record.Descriptor
		} else if !errors.Is(lookup, core.ErrNotFound) {
			return lookup
		}
		if e = n.s.CheckMPCBinding(c, tx, r.Task.Pair.PairingID, d); e != nil {
			return e
		}
		if r.Task.Protected() {
			if e = tx.MPCConfigs().Reserve(c, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, id, n.s.d.Now()); e != nil {
				return e
			}
		}
		if e = n.AuthorizeMPC(c, tx, d); e != nil {
			return e
		}
		if errors.Is(lookup, core.ErrNotFound) {
			created = true
			old, e = tx.MPCSessions().Create(c, d, d.ExpiresAt)
		}
		if e != nil {
			return e
		}
		if old.Record.Descriptor != d {
			return core.ErrScopeMismatch
		}
		out = old.Record
		return nil
	})
	if err == nil && created {
		n.s.keygenProgress(id, "KEYGEN_SESSION_CREATED")
	}
	return
}
func (n *TaskParticipant) AuthorizeMPC(ctx context.Context, tx storage.TxPorts, d m.Descriptor) error {
	if d.Scope.Operation.Kind == m.Refresh {
		v, e := tx.Refresh().Get(ctx, d.Scope.SessionID)
		if e != nil {
			return e
		}
		if v.Descriptor != d {
			return core.ErrScopeMismatch
		}
		return n.checkRefresh(tx, v, true)
	}
	if d.Scope.Operation.Kind == m.Sign {
		return n.authorizeSign(ctx, tx, d)
	}
	if d.Scope.Operation.Kind != m.Keygen {
		return core.ErrAuthorizationDenied
	}
	r, e := tx.OwnerTasks().Get(ctx, n.s.d.Instance, core.OperationID(d.Scope.Operation.WalletCreationID))
	if e != nil {
		return e
	}
	if r.Phase != p.TaskWalletConfirmed || r.Task.Kind == p.WalletBind || r.SessionID != d.Scope.SessionID {
		return core.ErrAuthorizationDenied
	}
	want, e := n.descriptor(r.Task, r.SessionID, r.ProofHash)
	if r.Renewal != nil {
		if d.Scope.SessionID == r.Renewal.PreviousID {
			return core.ErrAuthorizationDenied
		}
		want.CreatedAt, want.ExpiresAt = r.Renewal.From, r.Renewal.Until
	}
	if e == nil && d.Scope.Operation.OwnerCommandHash != want.Scope.Operation.OwnerCommandHash {
		// A pre-existing session row alone cannot stand in for a new Owner grant.
		if x := tx.MPCSessions().VerifyCurrentRetry(ctx, d, identity.MessageTime(n.s.d.Now().UnixMilli())); x != nil {
			return x
		}
		stored, x := tx.MPCSessions().Get(ctx, d.Scope.SessionID)
		if x != nil || stored.Record.Descriptor != d {
			return core.ErrAuthorizationDenied
		}
		want.CreatedAt, want.ExpiresAt = d.CreatedAt, d.ExpiresAt
		want.Scope.Operation.OwnerCommandHash = d.Scope.Operation.OwnerCommandHash
	}
	if e != nil || d != want {
		return core.ErrScopeMismatch
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, n.s.d.Instance)
	if e != nil || owner.Key.KeyID != r.Proof.Message.Header.KeyID || uint64(owner.Ref.CredentialVersion) != uint64(r.Proof.Message.Header.CredentialVersion) {
		return core.ErrAuthorizationDenied
	}
	w, e := tx.Wallets().Get(ctx, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID})
	if e != nil || w.Mode != core.WalletMPC2of2 {
		return core.ErrAuthorizationDenied
	}
	if r.Task.Protected() {
		if w.State != core.WalletCreatePending || tx.MPCConfigs().Owns(ctx, w.Ref, r.Task.ID) != nil {
			return core.ErrAuthorizationDenied
		}
	} else if w.State != core.WalletRecoveryLocked {
		return core.ErrAuthorizationDenied
	}
	return d.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli()))
}

func (n *TaskParticipant) AuthorizeProposedSuccessor(ctx context.Context, tx storage.TxPorts, old, next m.Descriptor) error {
	r, e := tx.OwnerTasks().Get(ctx, n.s.d.Instance, core.OperationID(old.Scope.Operation.WalletCreationID))
	if e != nil {
		return e
	}
	if permitsRenewal(r, old, next) {
		owner, x := tx.Identity().GetActiveOwner(ctx, n.s.d.Instance)
		if x != nil || owner.Key.KeyID != r.Proof.Message.Header.KeyID || uint64(owner.Ref.CredentialVersion) != uint64(r.Proof.Message.Header.CredentialVersion) {
			return core.ErrAuthorizationDenied
		}
		return next.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli()))
	}
	if r.SessionID == next.Scope.SessionID {
		return n.AuthorizeMPC(ctx, tx, next)
	}
	return n.AuthorizeMPC(ctx, tx, old)
}
func (n *TaskParticipant) AuthorizeUnstartedRetry(ctx context.Context, tx storage.TxPorts, old, next m.Descriptor) error {
	r, e := tx.OwnerTasks().Get(ctx, n.s.d.Instance, core.OperationID(old.Scope.Operation.WalletCreationID))
	if e != nil {
		return e
	}
	if permitsRenewal(r, old, next) {
		return nil
	}
	if !r.Task.RetryOpening || m.ValidateSuccessor(old, next) != nil || next.CreatedAt != old.CreatedAt || next.ExpiresAt != old.ExpiresAt {
		return core.ErrAuthorizationDenied
	}
	return nil
}
func permitsRenewal(r p.TaskRecord, old, next m.Descriptor) bool {
	g := r.Renewal
	return g != nil && (r.SessionID == g.PreviousID || r.SessionID == g.NextID) && r.Task.ID == core.OperationID(old.Scope.Operation.WalletCreationID) && g.PreviousID == old.Scope.SessionID && g.NextID == next.Scope.SessionID && next.CreatedAt == g.From && next.ExpiresAt == g.Until && m.ValidateSuccessor(old, next) == nil
}
func (n *TaskParticipant) Attempt(ctx context.Context, r p.TaskRecord) (out m.Record, started bool, nominated string, err error) {
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		s, e := tx.MPCSessions().Get(c, r.SessionID)
		if e != nil {
			return e
		}
		out = s.Record
		ev, e := tx.MPCSessions().LatestKeygen(c, storage.KeygenReportScope{WalletID: r.Task.Wallet.WalletID, BindingHash: s.Record.Descriptor.Scope.WalletBindingHash}, string(r.Task.ID))
		if e != nil || ev.SessionID != r.SessionID {
			return core.ErrScopeMismatch
		}
		started = ev.StartAllocated
		nominated, e = tx.OwnerTasks().OpeningNomination(c, r.SessionID)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	return
}
func (n *TaskParticipant) Pending(ctx context.Context, after string, pageSize int, enableMPC, enableCommit bool) (out []core.OperationID, err error) {
	lease, e := n.lease(ctx)
	if e != nil || lease.Validate() != nil {
		return nil, core.ErrInstanceSealed
	}
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var x error
		out, x = tx.OwnerTasks().Pending(tx.Context(), n.s.d.Instance, after, pageSize, enableMPC, enableCommit)
		return x
	})
	return
}
