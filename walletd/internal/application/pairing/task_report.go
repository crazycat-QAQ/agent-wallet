package pairing

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type taskView struct {
	GrantHash  string               `json:"effective_grant_hash"`
	GrantUntil identity.MessageTime `json:"effective_until"`
	SessionID  string               `json:"session_id,omitempty"`

	OwnerProofHash string                `json:"owner_proof_hash"`
	WorkflowPhase  string                `json:"phase"`
	Instance       core.InstanceID       `json:"instance"`
	TaskID         core.OperationID      `json:"task_id"`
	Kind           p.TaskKind            `json:"task_type"`
	Phase          p.TaskPhase           `json:"binding_phase"`
	PairState      string                `json:"pair_state,omitempty"`
	BindingState   string                `json:"wallet_binding_state,omitempty"`
	CreationState  string                `json:"creation_state,omitempty"`
	CommitReceipt  string                `json:"creation_receipt_hash,omitempty"`
	ActiveConfigID string                `json:"active_config_id,omitempty"`
	WalletState    core.WalletState      `json:"wallet_state,omitempty"`
	Latest         *storage.KeygenEvent  `json:"latest,omitempty"`
	NextAction     string                `json:"next_action"`
	Proposal       *ownerRetryProposal   `json:"retry_proposal,omitempty"`
	Events         []storage.TaskEvent   `json:"binding_events,omitempty"`
	MPCEvents      []storage.KeygenEvent `json:"mpc_events,omitempty"`
	BindingCursor  uint64                `json:"binding_cursor"`
	MPCCursor      uint64                `json:"mpc_cursor"`
	PeerStatus     string                `json:"peer_status,omitempty"`
	Policy         *keygenPeerEvidence   `json:"policy,omitempty"`
}

// One public task timeline derived from committed facts. The underlying
// session and wallet states remain visible for independent A/B reconciliation.
func (v taskView) workflowPhase() string {
	switch v.NextAction {
	case "BINDING_COMPLETED", "BINDING_BLOCKED", "AUTHORIZATION_EXPIRED", "OWNER_REAUTH_REQUIRED", "WALLET_ACTIVE":
		return v.NextAction
	}
	if v.CreationState != "" {
		return v.CreationState
	}
	if v.Latest != nil {
		switch v.Latest.State {
		case m.Unknown, m.Aborted:
			return "RECONCILING"
		case m.Completed:
			return "PROTOCOL_COMPLETED"
		case m.Running:
			return "KEYGEN_RUNNING"
		default:
			return string(v.Latest.State)
		}
	}
	return string(v.Phase)
}

func (s *Sessions) taskObservation(ctx context.Context, tx storage.TxPorts, q peer.Command) (peer.Result, p.TaskRecord, error) {
	id := q.Payload
	v := taskView{Instance: s.d.Instance, NextAction: "OBSERVE_TASK"}
	if q.Action == peer.TaskEvents {
		v.BindingCursor = binary.BigEndian.Uint64(id)
		v.MPCCursor = binary.BigEndian.Uint64(id[8:])
		id = id[16:]
	}
	r, e := tx.OwnerTasks().Get(ctx, s.d.Instance, core.OperationID(string(id)))
	if e != nil {
		return peer.Result{}, r, e
	}
	t := r.Task
	if q.WalletID != t.Wallet.WalletID || q.PairingID != t.Pair.PairingID || q.Version != t.Wallet.Version {
		return peer.Result{}, r, core.ErrScopeMismatch
	}
	v.TaskID, v.Kind, v.Phase = t.ID, t.Kind, r.Phase
	v.OwnerProofHash = hex.EncodeToString(r.ProofHash[:])
	pair, e := tx.Peering().Get(ctx, s.d.Instance, peer.InstanceBinding, q.PairingID)
	if e == nil {
		v.PairState = pair.Body.State
	} else if !errors.Is(e, core.ErrNotFound) {
		return peer.Result{}, r, e
	}
	wb, e := tx.Peering().Get(ctx, s.d.Instance, peer.WalletBinding, string(q.WalletID))
	if e == nil {
		v.BindingState = wb.Body.State
	} else if !errors.Is(e, core.ErrNotFound) {
		return peer.Result{}, r, e
	}
	w, e := tx.Wallets().Get(ctx, core.WalletRef{InstanceID: s.d.Instance, WalletID: q.WalletID})
	if e == nil {
		v.WalletState = w.State
	} else if !errors.Is(e, core.ErrNotFound) {
		return peer.Result{}, r, e
	}
	hash, e := s.d.Codec.HashWalletBinding(t.Wallet)
	if e != nil {
		return peer.Result{}, r, e
	}
	scope := storage.KeygenReportScope{WalletID: q.WalletID, BindingHash: hash}
	latest, e := tx.MPCSessions().LatestKeygen(ctx, scope, string(t.ID))
	if e == nil {
		v.Latest = &latest
	} else if !errors.Is(e, core.ErrNotFound) {
		return peer.Result{}, r, e
	}
	_, until, e := s.taskWindow(ctx, tx, r)
	if e != nil {
		return peer.Result{}, r, e
	}
	v.GrantHash = hex.EncodeToString(r.Proof.Message.Header.BodyHash[:])
	if r.Renewal != nil {
		v.GrantHash = hex.EncodeToString(r.Renewal.SigningHash[:])
	}
	v.GrantUntil = until
	v.SessionID = r.SessionID
	switch {
	case t.Kind == p.WalletBind && r.Phase == p.TaskWalletConfirmed:
		v.NextAction = "BINDING_COMPLETED"
	case v.Latest != nil && v.Latest.State.Terminal():
		kv := keygenView{Latest: v.Latest, NextAction: "RECONCILE_CREATION"}
		if e = s.setRetryAction(ctx, tx, &kv); e != nil {
			return peer.Result{}, r, e
		}
		v.NextAction, v.Proposal = kv.NextAction, kv.Proposal
	case identity.MessageTime(s.d.Now().UnixMilli()) >= until:
		v.NextAction = "AUTHORIZATION_EXPIRED"
	case r.Phase == p.TaskWalletConfirmed && v.Latest == nil:
		v.NextAction = "AWAITING_KEYGEN"
	}
	completion, x := tx.Peering().Get(ctx, s.d.Instance, peer.CreationRecord, string(id))
	if x == nil {
		v.CreationState = completion.Body.State
		digest, x := s.d.PeerCodec.HashPeerRecord(completion.Body)
		v.CommitReceipt = hex.EncodeToString(digest[:])
		if x != nil {
			return peer.Result{}, r, x
		}
		if q.Action == peer.TaskReceipt {
			raw, x := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, completion)
			return peer.Result{State: v.CreationState, Version: completion.Body.Version, Hash: v.CommitReceipt, Receipt: raw}, r, x
		}
		if completion.Body.State == CreateCommitted {
			if r.Task.Protected() && v.WalletState == core.WalletActive {
				cfg, e := tx.MPCConfigs().Active(ctx, w.Ref)
				if e != nil {
					return peer.Result{}, r, e
				}
				v.ActiveConfigID = hex.EncodeToString(cfg.Config[:])
			}
			v.NextAction = "LOCAL_COMMITTED"
			if s.d.Role == core.RoleLocal && v.WalletState == core.WalletActive {
				v.NextAction = "WALLET_ACTIVE"
			}
		} else {
			v.NextAction = "RECONCILE_CREATION"
		}
	} else if !errors.Is(x, core.ErrNotFound) {
		return peer.Result{}, r, x
	}
	if q.Action == peer.TaskReceipt {
		return peer.Result{}, r, core.ErrNotFound
	}
	if v.PairState == "REVOKED" || v.BindingState == "REVOKED" || v.BindingState == "CONFLICT" {
		v.NextAction = "BINDING_BLOCKED"
	}
	v.WorkflowPhase = v.workflowPhase()
	state := "TASK_STATUS"
	if q.Action == peer.TaskEvents {
		state = "TASK_EVENTS"
		v.Events, e = tx.OwnerTasks().Events(ctx, s.d.Instance, t.ID, v.BindingCursor)
		if e != nil {
			return peer.Result{}, r, e
		}
		if n := len(v.Events); n > 0 {
			v.BindingCursor = v.Events[n-1].Cursor
		}
		rows, e := tx.MPCSessions().KeygenEvents(ctx, scope, v.MPCCursor)
		if e != nil {
			return peer.Result{}, r, e
		}
		for _, row := range rows {
			v.MPCCursor = row.Cursor
			if row.CreationID == string(t.ID) {
				v.MPCEvents = append(v.MPCEvents, row)
			}
		}
	}
	raw, e := json.Marshal(v)
	return peer.Result{State: state, Version: t.Wallet.Version, Hash: hex.EncodeToString(r.Proof.Message.Header.BodyHash[:]), Payload: raw}, r, e
}
func (s *Sessions) readTask(ctx context.Context, lease secret.InstanceUnlockLease, q peer.OwnerRequest) (peer.Result, error) {
	ctx = storage.PeerAdmission(ctx)
	var out peer.Result
	var r p.TaskRecord
	owner, e := s.peerOwner(ctx, q, identity.ActionOwnerTaskRead)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	var exists bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.current(c, tx, owner, h.Identity()); e != nil {
			return e
		}
		_, x := tx.Operations().Get(c, core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance}, OperationID: q.Body.OperationID})
		if x == nil {
			exists = true
			return nil
		}
		if !errors.Is(x, core.ErrNotFound) {
			return x
		}
		out, r, x = s.taskObservation(c, tx, q.Body)
		return x
	})
	if e != nil {
		return out, e
	}
	if exists {
		return s.ownerResult(ctx, owner, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
	}
	if q.Body.Action == peer.TaskReceipt {
		return s.ownerResult(ctx, owner, q, func(c context.Context, tx storage.TxPorts) error { return s.current(c, tx, owner, h.Identity()) }, out)
	}
	if q.Body.Profile != "" {
		if s.d.Role != core.RoleLocal {
			return peer.Result{}, core.ErrScopeMismatch
		}
		var view taskView
		if json.Unmarshal(out.Payload, &view) != nil {
			return peer.Result{}, core.ErrStorageFailure
		}
		remote, request, x := s.call(ctx, h, r.Task.Pair, q, peer.TaskPeerState, q.Body.Payload)
		if x != nil {
			if !errors.Is(x, core.ErrAuthenticationUnavailable) && !errors.Is(x, core.ErrAuthorizationDenied) && !errors.Is(x, core.ErrIdentityUnavailable) {
				return peer.Result{}, x
			}
			view.PeerStatus = "UNCONFIRMED"
		} else {
			var b taskView
			if remote.State != out.State || remote.Hash != out.Hash || remote.Version != out.Version || json.Unmarshal(remote.Payload, &b) != nil || b.TaskID != view.TaskID || b.OwnerProofHash != view.OwnerProofHash || b.Instance != r.Task.Pair.Devices.Policy.Instance || b.Policy != nil {
				return peer.Result{}, core.ErrScopeMismatch
			}
			ev := &keygenPeerEvidence{Result: remote}
			ev.Command, x = s.d.PeerCodec.EncodePeerCommand(request.Body)
			if x != nil {
				return peer.Result{}, x
			}
			ev.Proof, x = s.d.Identity.EncodeSignedPeerEnvelope(request.Proof)
			if x != nil {
				return peer.Result{}, x
			}
			view.Policy, view.PeerStatus = ev, "CONFIRMED"
		}
		out.Payload, e = json.Marshal(view)
		if e != nil {
			return peer.Result{}, e
		}
	}
	body, e := json.Marshal(out)
	if e != nil {
		return peer.Result{}, e
	}
	rec, e := s.signRecordFor(ctx, h, peer.Head{Instance: s.d.Instance, Kind: peer.PairRuntime, ID: string(r.Task.ID)}, r.Task.Pair, out.State, body, owner.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return peer.Result{}, e
	}
	out.Receipt, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, rec)
	if e != nil {
		return peer.Result{}, e
	}
	return s.ownerResult(ctx, owner, q, func(c context.Context, tx storage.TxPorts) error { return s.current(c, tx, owner, h.Identity()) }, out)
}
