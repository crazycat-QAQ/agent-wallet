package pairing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	dispatch "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

var auditDestination = outbox.Destination{ID: outbox.PeerAudit, Kind: outbox.Mirror}

type mirrorBatch struct{ Events []dispatch.Delivery }

func (n *TaskParticipant) WalletTargetsPage(ctx context.Context, after string, pageSize int) (targets []PolicyTarget, next string, err error) {
	s := n.s
	if s.d.Role != core.RoleLocal {
		return nil, "", core.ErrScopeMismatch
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rows, e := tx.Peering().List(tx.Context(), s.d.Instance, p.WalletBinding, after, uint32(pageSize))
		if e != nil {
			return e
		}
		for _, r := range rows {
			if r.Body.State != "ACTIVE" {
				continue
			}
			var st walletState
			if json.Unmarshal(r.Body.Payload, &st) != nil {
				return core.ErrStorageFailure
			}
			targets = append(targets, PolicyTarget{r.Body.PairingID, st.Binding.WalletID, st.Binding.Devices.Policy.Instance})
		}
		if len(rows) == pageSize {
			next = rows[len(rows)-1].Body.ID
		}
		return nil
	})
	return
}
func (s *Sessions) acceptAudit(c context.Context, tx storage.TxPorts, ref core.WalletRef, source base.Device, list []dispatch.Delivery) error {
	if len(list) > 8 {
		return core.ErrInvalidArgument
	}
	expected := audit.Chain{Environment: s.d.Environment, Wallet: core.WalletRef{InstanceID: source.Instance, WalletID: ref.WalletID}, Actor: source.Role}
	for _, v := range list {
		ev := v.Envelope.Signed.Event
		if v.Claim.Validate() != nil || v.Claim.Ref.Chain != expected || ev.Chain != expected || v.Claim.Ref.EventID != ev.EventID || v.Claim.Ref.Destination != auditDestination || ev.KeyID != identity.IdentityKeyID(v.Envelope.AuditKey) {
			return core.ErrScopeMismatch
		}
		if e := tx.Outbox().Accept(c, ref, auditDestination, v.Envelope); e != nil {
			return e
		}
	}
	return nil
}
func (s *Sessions) receiveAudit(ctx context.Context, principal peerPrincipal) (result p.Result, err error) {
	b := principal.request.Body
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: b.WalletID}
	chain := audit.Chain{Environment: s.d.Environment, Wallet: ref, Actor: core.RolePolicy}
	svc, _ := dispatch.New(s.d.Now, 30*time.Second)
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		_, binding, e := s.activeWallet(c, tx, b.PairingID, b.WalletID)
		if e != nil || binding.Binding.Version != b.Version || binding.Binding.Devices != principal.pair.Devices {
			return core.ErrAuthorizationDenied
		}
		if b.Action == p.AuditAck {
			var claims []outbox.Claim
			if json.Unmarshal(b.Payload, &claims) != nil || len(claims) == 0 || len(claims) > 8 {
				return core.ErrInvalidArgument
			}
			for _, claim := range claims {
				if claim.Ref.Chain != chain || claim.Ref.Destination != auditDestination || claim.WorkerID != b.PairingID {
					return core.ErrScopeMismatch
				}
				if e = svc.Delivered(c, tx, claim); e != nil {
					return e
				}
			}
			result.State = "AUDIT_ACK"
			return nil
		}
		var batch mirrorBatch
		if json.Unmarshal(b.Payload, &batch) != nil {
			return core.ErrInvalidMessageEncoding
		}
		if e = s.acceptAudit(c, tx, ref, principal.remote, batch.Events); e != nil {
			return e
		}
		items, e := svc.ClaimDelivery(c, tx, chain, auditDestination, b.PairingID)
		if e != nil {
			return e
		}
		result.Payload, e = json.Marshal(mirrorBatch{items})
		result.State = "AUDIT_BATCH"
		return e
	})
	return
}

// A initiates the pinned connection for both directions. Successful signed
// responses acknowledge the exact request; B's claims require a separate Ack.
func (n *TaskParticipant) SyncAuditMirror(ctx context.Context, t PolicyTarget) error {
	s := n.s
	if s.d.Role != core.RoleLocal {
		return core.ErrScopeMismatch
	}
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	svc, _ := dispatch.New(s.d.Now, 30*time.Second)
	var pair base.Authorization
	var version core.StateVersion
	var outgoing []dispatch.Delivery
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: t.WalletID}
	check := func(c context.Context, tx storage.TxPorts) error {
		a, e := s.approval(c, tx, t.PairID, h.Identity())
		if e != nil {
			return e
		}
		_, b, e := s.activeWallet(c, tx, t.PairID, t.WalletID)
		if e != nil || b.Binding.Devices != a.Devices || a.Devices.Policy.Instance != t.PolicyInstance || version != 0 && version != b.Binding.Version {
			return core.ErrScopeMismatch
		}
		version = b.Binding.Version
		pair = a
		return nil
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := check(tx.Context(), tx); e != nil {
			return e
		}
		var e error
		outgoing, e = svc.ClaimDelivery(tx.Context(), tx, audit.Chain{Environment: s.d.Environment, Wallet: ref, Actor: core.RoleLocal}, auditDestination, t.PairID)
		return e
	})
	if e != nil {
		return e
	}
	call := func(action p.Action, v any) (p.Result, error) {
		body, e := json.Marshal(v)
		if e != nil {
			return p.Result{}, e
		}
		var nonce [16]byte
		rand.Read(nonce[:])
		at := identity.MessageTime(s.d.Now().UnixMilli())
		profile := string(t.PolicyInstance)
		if resolver, ok := s.caller.(interface{ ProfileFor(string) string }); ok {
			profile = resolver.ProfileFor(profile)
		}
		res, _, e := s.callWithin(ctx, h, pair, p.Command{OperationID: core.OperationID(hex.EncodeToString(nonce[:])), Version: version, WalletID: t.WalletID, Profile: profile}, action, body, at, at+60000)
		return res, e
	}
	result, e := call(p.AuditExchange, mirrorBatch{outgoing})
	if e != nil {
		return e
	}
	var incoming mirrorBatch
	if result.State != "AUDIT_BATCH" || json.Unmarshal(result.Payload, &incoming) != nil {
		return core.ErrScopeMismatch
	}
	var acks []outbox.Claim
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := check(c, tx); e != nil {
			return e
		}
		if e := s.acceptAudit(c, tx, ref, pair.Devices.Policy, incoming.Events); e != nil {
			return e
		}
		for _, v := range incoming.Events {
			acks = append(acks, v.Claim)
		}
		for _, v := range outgoing {
			if e := svc.Delivered(c, tx, v.Claim); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil || len(acks) == 0 {
		return e
	}
	result, e = call(p.AuditAck, acks)
	if e == nil && result.State != "AUDIT_ACK" {
		return core.ErrScopeMismatch
	}
	return e
}

// Owner queries a delivered fact by its original source and event ID. Keep the
// filtered Agent Events cursor separate from the signed cross-device evidence.
func (s *Sessions) readDelivery(ctx context.Context, q p.OwnerRequest) (out p.Result, err error) {
	b := q.Body
	var key outbox.Ref
	if b.Validate() != nil || b.Instance != s.d.Instance || b.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(b.OperationID) || json.Unmarshal(b.Payload, &key) != nil || key.Validate() != nil || key.Chain.Wallet.WalletID != b.WalletID || key.Chain.Environment != b.Environment {
		return out, core.ErrScopeMismatch
	}
	ref := core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	owner, e := s.ownerFor(ctx, q.Proof, identity.APIAction(b.Action), hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID})
	if e != nil {
		return out, e
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, owner); e != nil {
			return e
		}
		v, e := tx.Outbox().Received(c, ref, key)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(v)
		out = p.Result{State: "DELIVERED", Version: v.Signed.Event.Sequence, Payload: raw}
		return e
	})
	return
}
