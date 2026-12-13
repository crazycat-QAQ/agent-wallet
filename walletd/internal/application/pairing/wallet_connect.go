package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) ConnectWallet(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || s.d.Role != core.RoleLocal {
		return out, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerWalletConnect)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	_, st, e := s.walletRecord(ctx, q.Body.WalletID)
	if e != nil {
		return out, e
	}
	if st.Binding.Version != q.Body.Version {
		return out, core.ErrVersionConflict
	}
	if e = s.validateWalletDeclaration(ctx, h, st.Binding, q.Body.PairingID); e != nil {
		return out, e
	}
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return out, e
	}
	local, _, e := s.walletRecord(ctx, q.Body.WalletID)
	if e != nil {
		return out, e
	}
	if local.Body.State != "PENDING" && local.Body.State != "COMMITTING" && local.Body.State != "ACTIVE" {
		return out, core.ErrInvalidTransition
	}
	var effects []recordEffect
	if local.Body.State == "PENDING" {
		effect, e := s.prepareWalletRecord(ctx, h, st, q.Body.PairingID, "COMMITTING", nil, p.ProofHash(), string(q.Body.OperationID))
		if e != nil {
			return out, e
		}
		effects = append(effects, effect)
	}
	hash, _ := s.d.Codec.HashWalletBinding(st.Binding)
	hashText := "0x" + hex.EncodeToString(hash[:])
	_, e = s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		return s.applyEffects(c, tx, effects)
	}, model.Result{State: "WALLET_CONNECT_ACCEPTED", Hash: hashText, Version: st.Binding.Version})
	if e != nil {
		return out, e
	}
	local, _, e = s.walletRecord(ctx, q.Body.WalletID)
	if e != nil {
		return out, e
	}
	if local.Body.State == "ACTIVE" {
		raw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, local)
		if e != nil {
			return out, e
		}
		_, _, e = s.call(ctx, h, a, q, model.WalletAck, raw)
		if e != nil {
			return out, e
		}
		return model.Result{State: "WALLET_BOUND", Hash: hashText, Version: st.Binding.Version}, nil
	}
	decl, _ := s.d.Codec.EncodeWalletBinding(st.Binding)
	ready, _, e := s.call(ctx, h, a, q, model.WalletClaim, decl)
	if e != nil {
		return out, e
	}
	if ready.State == "CONFLICT" {
		effect, e := s.prepareWalletRecord(ctx, h, st, q.Body.PairingID, "CONFLICT", ready.Payload, p.ProofHash(), string(q.Body.OperationID))
		if e != nil {
			return out, e
		}
		if e = s.commitWalletEffect(ctx, p, h, effect, true); e != nil {
			return out, e
		}
		return out, core.ErrVersionConflict
	}
	remote, e := s.verifyRemoteRecord(ctx, a, ready.Payload, model.WalletBinding, string(q.Body.WalletID))
	if e != nil {
		return out, e
	}
	var remoteState walletState
	if json.Unmarshal(remote.Body.Payload, &remoteState) != nil || remoteState.Binding != st.Binding {
		return out, core.ErrVersionConflict
	}
	localRaw, _ := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, local)
	committed, _, e := s.call(ctx, h, a, q, model.WalletCommit, localRaw)
	if e != nil {
		return out, e
	}
	remote, e = s.verifyRemoteRecord(ctx, a, committed.Payload, model.WalletBinding, string(q.Body.WalletID))
	if e != nil {
		return out, e
	}
	if remote.Body.State != "ACTIVE" || json.Unmarshal(remote.Body.Payload, &remoteState) != nil || remoteState.Binding != st.Binding {
		return out, core.ErrVersionConflict
	}
	effect, e := s.prepareWalletRecord(ctx, h, st, q.Body.PairingID, "ACTIVE", committed.Payload, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return out, e
	}
	if e = s.commitWalletEffect(ctx, p, h, effect, false); e != nil {
		return out, e
	}
	raw, _ := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, effect.Record)
	if _, _, e = s.call(ctx, h, a, q, model.WalletAck, raw); e != nil {
		return out, e
	}
	return model.Result{State: "WALLET_BOUND", Hash: hashText, Version: st.Binding.Version}, nil
}
func (s *Sessions) commitWalletEffect(ctx context.Context, p identity.PrincipalContext, h identity.DeviceKeyHandle, effect recordEffect, lock bool) error {
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		if e := s.applyEffects(tx.Context(), tx, []recordEffect{effect}); e != nil {
			return e
		}
		if lock {
			var st walletState
			if json.Unmarshal(effect.Record.Body.Payload, &st) != nil {
				return core.ErrStorageFailure
			}
			ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: st.Binding.WalletID}
			w, e := tx.Wallets().Get(tx.Context(), ref)
			if e != nil {
				return e
			}
			_, e = tx.Peering().LockWallet(tx.Context(), ref, w.Version, s.d.Now().UTC())
			return e
		}
		return nil
	})
}
