package pairing

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// A node can attest to its own execution only. Activation and permission to
// start again require the creation workflow's bilateral evidence.
type keygenView struct {
	Proposal   *ownerRetryProposal   `json:"retry_proposal,omitempty"`
	Instance   core.InstanceID       `json:"instance"`
	Role       core.NodeRole         `json:"role"`
	WalletID   core.WalletID         `json:"wallet_id"`
	KeyRef     string                `json:"key_ref"`
	CreationID string                `json:"creation_id,omitempty"`
	Latest     *storage.KeygenEvent  `json:"latest,omitempty"`
	NextAction string                `json:"next_action,omitempty"`
	Events     []storage.KeygenEvent `json:"events,omitempty"`
	NextCursor uint64                `json:"next_cursor"`
	PeerStatus string                `json:"peer_status,omitempty"`
	Policy     *keygenPeerEvidence   `json:"policy,omitempty"`
}

type keygenPeerEvidence struct {
	Command []byte       `json:"command"`
	Proof   []byte       `json:"proof"`
	Result  model.Result `json:"result"`
}

func nextKeygenAction(e *storage.KeygenEvent) string {
	if e == nil {
		return "NO_LOCAL_EVIDENCE"
	}
	if e.Kind == "REAUTH_RECORDED" {
		return "REAUTH_RECORDED"
	}
	if e.State.Terminal() {
		return "RECONCILE_CREATION"
	}
	return "OBSERVE_SESSION"
}

func (s *Sessions) keygenObservation(ctx context.Context, tx storage.TxPorts, q model.Command) (model.Result, error) {
	var out model.Result
	_, w, e := s.activeWallet(ctx, tx, q.PairingID, q.WalletID)
	if e != nil {
		return out, e
	}
	if w.Binding.Version != q.Version {
		return out, core.ErrVersionConflict
	}
	hash, e := s.d.Codec.HashWalletBinding(w.Binding)
	if e != nil {
		return out, e
	}
	view := keygenView{Instance: s.d.Instance, Role: s.d.Role, WalletID: q.WalletID, KeyRef: w.Binding.KeyRef}
	scope := storage.KeygenReportScope{WalletID: q.WalletID, BindingHash: hash}
	out.Hash, out.Version = hex.EncodeToString(hash[:]), q.Version
	if q.Action == model.KeygenEvents {
		view.NextCursor = binary.BigEndian.Uint64(q.Payload)
		view.Events, e = tx.MPCSessions().KeygenEvents(ctx, scope, view.NextCursor)
		if e != nil {
			return model.Result{}, e
		}
		if n := len(view.Events); n > 0 {
			view.NextCursor = view.Events[n-1].Cursor
		}
		out.State = "KEYGEN_SESSION_EVENTS"
	} else {
		view.CreationID = string(q.Payload)
		item, e := tx.MPCSessions().LatestKeygen(ctx, scope, view.CreationID)
		if e == nil {
			view.Latest = &item
			view.NextCursor = item.Cursor
		} else if !errors.Is(e, core.ErrNotFound) {
			return model.Result{}, e
		}
		view.NextAction = nextKeygenAction(view.Latest)
		if q.Action == model.KeygenInspect {
			e = s.setRetryAction(ctx, tx, &view)
			if e != nil {
				return model.Result{}, e
			}
		}
		out.State = "KEYGEN_SESSION_STATUS"
	}
	out.Payload, e = json.Marshal(view)
	return out, e
}

func (s *Sessions) readOwnerKeygen(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (model.Result, error) {
	var zero model.Result
	if s == nil || ctx == nil || (q.Body.Profile != "" && s.d.Role != core.RoleLocal) {
		return zero, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return zero, e
	}
	defer s.leave()
	owner, e := s.peerOwner(ctx, q, identity.ActionOwnerKeygenRead)
	if e != nil {
		return zero, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	var pair base.Authorization
	var out model.Result
	var recorded bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		if e := s.current(call, tx, owner, h.Identity()); e != nil {
			return e
		}
		var err error
		pair, err = s.approval(call, tx, q.Body.PairingID, h.Identity())
		if err != nil {
			return err
		}
		_, bound, err := s.activeWallet(call, tx, q.Body.PairingID, q.Body.WalletID)
		if err != nil {
			return err
		}
		if bound.Binding.Version != q.Body.Version {
			return core.ErrVersionConflict
		}
		_, err = tx.Operations().Get(call, core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance}, OperationID: q.Body.OperationID})
		if err == nil {
			recorded = true
			return nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		out, err = s.keygenObservation(call, tx, q.Body)
		return err
	})
	if e != nil {
		return zero, e
	}
	if recorded {
		return s.ownerResult(ctx, owner, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, zero)
	}
	if q.Body.Profile != "" {
		out, e = s.withPeerObservation(ctx, h, pair, q, out)
		if e != nil {
			return zero, e
		}
	}
	// Bind the returned snapshot (including the original B receipt, if any)
	// to the precise signed Owner query. Repeating the query ID returns its
	// original snapshot; polling uses a new read command.
	body, e := json.Marshal(out)
	if e != nil {
		return zero, e
	}
	head := model.Head{Instance: s.d.Instance, Kind: model.PairRuntime, ID: q.Body.PairingID}
	record, e := s.signRecord(ctx, h, head, q.Body.PairingID, out.State, body, owner.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return zero, e
	}
	out.Receipt, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, record)
	if e != nil {
		return zero, e
	}
	return s.ownerResult(ctx, owner, q, func(call context.Context, tx storage.TxPorts) error {
		if e := s.current(call, tx, owner, h.Identity()); e != nil {
			return e
		}
		if _, e := s.approval(call, tx, q.Body.PairingID, h.Identity()); e != nil {
			return e
		}
		_, w, e := s.activeWallet(call, tx, q.Body.PairingID, q.Body.WalletID)
		if e != nil {
			return e
		}
		hash, e := s.d.Codec.HashWalletBinding(w.Binding)
		if e != nil || w.Binding.Version != q.Body.Version || hex.EncodeToString(hash[:]) != out.Hash {
			return core.ErrScopeMismatch
		}
		return nil
	}, out)
}

func (s *Sessions) withPeerObservation(ctx context.Context, h identity.DeviceKeyHandle, pair base.Authorization, q model.OwnerRequest, out model.Result) (model.Result, error) {
	var view keygenView
	if json.Unmarshal(out.Payload, &view) != nil {
		return model.Result{}, core.ErrStorageFailure
	}
	peer, req, e := s.call(ctx, h, pair, q, model.KeygenPeerState, q.Body.Payload)
	switch {
	case errors.Is(e, core.ErrAuthenticationUnavailable), errors.Is(e, core.ErrAuthorizationDenied), errors.Is(e, core.ErrIdentityUnavailable):
		view.PeerStatus = "UNCONFIRMED"
	case e != nil:
		return model.Result{}, e
	default:
		var b keygenView
		if json.Unmarshal(peer.Payload, &b) != nil || b.Instance != pair.Devices.Policy.Instance || b.Role != core.RolePolicy || b.WalletID != q.Body.WalletID || b.KeyRef != view.KeyRef || b.CreationID != view.CreationID || peer.State != out.State || peer.Hash != out.Hash || peer.Version != out.Version {
			return model.Result{}, core.ErrScopeMismatch
		}
		canonical, e := json.Marshal(b)
		if e != nil || !bytes.Equal(canonical, peer.Payload) || !b.validPeerObservation() {
			return model.Result{}, core.ErrInvalidMessageEncoding
		}
		evidence := keygenPeerEvidence{Result: peer}
		evidence.Command, e = s.d.PeerCodec.EncodePeerCommand(req.Body)
		if e != nil {
			return model.Result{}, e
		}
		evidence.Proof, e = s.d.Identity.EncodeSignedPeerEnvelope(req.Proof)
		if e != nil {
			return model.Result{}, e
		}
		view.Policy, view.PeerStatus = &evidence, "VERIFIED"
	}
	out.Payload, e = json.Marshal(view)
	return out, e
}

func (v keygenView) validPeerObservation() bool {
	if v.Proposal != nil || v.Policy != nil || v.PeerStatus != "" || len(v.Events) != 0 || v.NextAction != nextKeygenAction(v.Latest) {
		return false
	}
	if v.Latest == nil {
		return v.NextCursor == 0
	}
	e := v.Latest
	if e.Kind == "REAUTH_RECORDED" || e.Kind == "OWNER_REAUTH_REQUIRED" {
		if (e.State != m.Aborted && e.State != m.Unknown) || !m.ValidSessionID(e.SuccessorID) || e.SuccessorID == e.SessionID {
			return false
		}
		if e.Kind == "OWNER_REAUTH_REQUIRED" && (!m.ValidSessionID(e.ProposalHash) || e.GrantHash != "") || e.Kind == "REAUTH_RECORDED" && (!m.ValidSessionID(e.GrantHash) || e.ProposalHash != "") {
			return false
		}
	} else if e.Kind != "SESSION_STATE" || e.SuccessorID != "" || e.ProposalHash != "" || e.GrantHash != "" {
		return false
	}
	if e.WalletID != v.WalletID || e.CreationID != v.CreationID || e.KeyRef != v.KeyRef || !m.ValidSessionID(e.SessionID) || !m.ValidSessionID(e.DescriptorHash) || e.Cursor == 0 || e.Cursor != v.NextCursor || e.Cursor > core.MaxVersion || e.Version == 0 || uint64(e.Version) > core.MaxVersion || e.UpdatedAt == 0 || e.UpdatedAt > identity.MaxMessageTime || !e.State.Valid() {
		return false
	}
	switch e.State {
	case m.Completed:
		return e.StartAllocated && e.Failure == m.NoFailure && m.ValidSessionID(e.OutcomeHash)
	case m.Aborted:
		if !m.ValidSessionID(e.OutcomeHash) {
			return false
		}
		switch e.Failure {
		case m.ProtocolAborted:
			return e.StartAllocated
		case m.AuthorizationRejected, m.ExpiredBeforeRun, m.CancelledBeforeRun:
			return true
		}
		return false
	case m.Unknown:
		return e.OutcomeHash == "" && (e.Failure == m.DeliveryUnknown || e.Failure == m.ProtocolUnknown || e.Failure == m.ProcessRestarted || e.Failure == m.LeaseExpired)
	default:
		return e.OutcomeHash == "" && e.Failure == m.NoFailure && e.StartAllocated == (e.State == m.Running)
	}
}
