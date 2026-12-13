package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) prepareWalletRecord(ctx context.Context, h identity.DeviceKeyHandle, st walletState, pid, state string, remote []byte, source identity.MessageDigest, op string) (recordEffect, error) {
	head, e := s.recordHead(ctx, model.WalletBinding, string(st.Binding.WalletID))
	if e != nil {
		return recordEffect{}, e
	}
	st.RemoteReceipt = append([]byte(nil), remote...)
	payload, e := json.Marshal(st)
	if e != nil {
		return recordEffect{}, e
	}
	r, e := s.signRecord(ctx, h, head, pid, state, payload, source, op)
	return recordEffect{head, r}, e
}
func (s *Sessions) activeWallet(ctx context.Context, tx storage.TxPorts, pid string, wallet core.WalletID) (model.SignedRecord, walletState, error) {
	r, e := tx.Peering().Get(ctx, s.d.Instance, model.WalletBinding, string(wallet))
	if e != nil {
		return model.SignedRecord{}, walletState{}, core.ErrAuthorizationDenied
	}
	var st walletState
	if r.Body.State != "ACTIVE" || r.Body.PairingID != pid || json.Unmarshal(r.Body.Payload, &st) != nil || st.Binding.WalletID != wallet || st.Binding.Environment != s.d.Environment || (s.d.Now().UnixMilli() < int64(st.Binding.IssuedAt) || s.d.Now().UnixMilli() >= int64(st.Binding.ExpiresAt)) {
		return model.SignedRecord{}, walletState{}, core.ErrAuthorizationDenied
	}
	pair, e := tx.Peering().Get(ctx, s.d.Instance, model.InstanceBinding, pid)
	if e != nil || pair.Body.State != "ACTIVE" {
		return model.SignedRecord{}, walletState{}, core.ErrAuthorizationDenied
	}
	return r, st, nil
}
func (s *Sessions) peerWalletCurrent(ctx context.Context, tx storage.TxPorts, q model.Command) error {
	if q.WalletID == "" {
		return nil
	}
	pair, e := tx.Peering().Get(ctx, s.d.Instance, model.InstanceBinding, q.PairingID)
	if e != nil || pair.Body.State != "ACTIVE" {
		return core.ErrAuthorizationDenied
	}
	r, e := tx.Peering().Get(ctx, s.d.Instance, model.WalletBinding, string(q.WalletID))
	if e != nil || r.Body.PairingID != q.PairingID {
		return core.ErrAuthorizationDenied
	}
	var st walletState
	if json.Unmarshal(r.Body.Payload, &st) != nil || q.Action != model.PolicyDeliver && st.Binding.Version != q.Version || (s.d.Now().UnixMilli() < int64(st.Binding.IssuedAt) || s.d.Now().UnixMilli() >= int64(st.Binding.ExpiresAt)) {
		return core.ErrAuthorizationDenied
	}
	if q.Action == model.PaymentReceipt || q.Action == model.RecoverPayment || q.Action == model.LeaseProbe || q.Action == model.ReadyProbe || q.Action == model.AuditExchange || q.Action == model.AuditAck || q.Action == model.QuotaRead || q.Action == model.SignReserve || q.Action == model.PolicyHead || q.Action == model.WalletState || q.Action == model.PolicyDeliver || q.Action == model.KeygenPeerState || q.Action == model.TaskPeerState {
		if r.Body.State != "ACTIVE" {
			return core.ErrAuthorizationDenied
		}
	} else if r.Body.State != "PENDING" && r.Body.State != "COMMITTING" && r.Body.State != "ACTIVE" {
		return core.ErrAuthorizationDenied
	}
	return nil
}
func (s *Sessions) planWalletPeer(ctx context.Context, p peerPrincipal, h identity.DeviceKeyHandle) ([]recordEffect, model.Result, error) {
	q := p.request.Body
	r, st, e := s.walletRecord(ctx, q.WalletID)
	if e != nil || r.Body.PairingID != q.PairingID {
		return nil, model.Result{}, core.ErrAuthorizationDenied
	}
	if st.Renewal != nil || st.OwnerProof.Message.Header.BodyType == base.TaskBodyType || st.OwnerProof.Message.Header.BodyType == base.ProtectedTaskBodyType || st.OwnerProof.Message.Header.BodyType == base.SealedTaskBodyType {
		return nil, model.Result{}, core.ErrAuthorizationDenied
	}
	if e = s.validateWalletDeclaration(ctx, h, st.Binding, q.PairingID); e != nil {
		return nil, model.Result{}, e
	}
	if r.Body.State != "PENDING" && r.Body.State != "COMMITTING" && r.Body.State != "ACTIVE" {
		return nil, model.Result{}, core.ErrAuthorizationDenied
	}
	if q.Version != st.Binding.Version {
		return nil, model.Result{}, core.ErrVersionConflict
	}
	var other base.WalletPeerBinding
	if q.Action == model.WalletClaim {
		other, e = s.d.Codec.DecodeWalletBinding(q.Payload)
		if e != nil {
			return nil, model.Result{}, e
		}
	} else {
		remote, e := s.verifyRemoteRecord(ctx, p.pair, q.Payload, model.WalletBinding, string(q.WalletID))
		if e != nil {
			return nil, model.Result{}, e
		}
		var remoteState walletState
		if json.Unmarshal(remote.Body.Payload, &remoteState) != nil {
			return nil, model.Result{}, core.ErrInvalidMessageEncoding
		}
		other = remoteState.Binding
		if q.Action == model.WalletAck && remote.Body.State != "ACTIVE" || q.Action == model.WalletCommit && remote.Body.State != "COMMITTING" && remote.Body.State != "ACTIVE" {
			return nil, model.Result{}, core.ErrInvalidTransition
		}
	}
	if other.Version != st.Binding.Version || other.WalletID != st.Binding.WalletID {
		return nil, model.Result{}, core.ErrVersionConflict
	}
	desired := "COMMITTING"
	resultState := "WALLET_PREPARED"
	if other != st.Binding {
		desired = "CONFLICT"
		resultState = "CONFLICT"
	} else if q.Action == model.WalletCommit || q.Action == model.WalletAck || r.Body.State == "ACTIVE" {
		desired = "ACTIVE"
		resultState = "WALLET_BOUND"
	}
	var effects []recordEffect
	if r.Body.State != desired {
		effect, e := s.prepareWalletRecord(ctx, h, st, q.PairingID, desired, q.Payload, p.hash, string(q.OperationID))
		if e != nil {
			return nil, model.Result{}, e
		}
		effects = append(effects, effect)
		r = effect.Record
	}
	hash, e := s.d.Codec.HashWalletBinding(st.Binding)
	if e != nil {
		return nil, model.Result{}, e
	}
	raw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, r)
	if e != nil {
		return nil, model.Result{}, e
	}
	return effects, model.Result{State: resultState, Hash: "0x" + hex.EncodeToString(hash[:]), Version: st.Binding.Version, Payload: raw}, nil
}
func (s *Sessions) walletStateResult(ctx context.Context, p peerPrincipal) (model.Result, error) {
	var result model.Result
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, st, e := s.activeWallet(tx.Context(), tx, p.pair.PairingID, p.request.Body.WalletID)
		if e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), core.WalletRef{InstanceID: s.d.Instance, WalletID: st.Binding.WalletID})
		if e != nil {
			return core.ErrAuthorizationDenied
		}
		view := struct {
			WalletID       core.WalletID     `json:"wallet_id"`
			KeyRef         string            `json:"key_ref"`
			State          core.WalletState  `json:"wallet_state"`
			BindingVersion core.StateVersion `json:"binding_version"`
		}{w.Ref.WalletID, st.Binding.KeyRef, w.State, st.Binding.Version}
		payload, _ := json.Marshal(view)
		result = model.Result{State: "WALLET_BOUND", Version: st.Binding.Version, Payload: payload}
		return nil
	})
	return result, e
}
