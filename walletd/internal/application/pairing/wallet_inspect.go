package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) InspectWallet(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || s.d.Role != core.RoleLocal {
		return out, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerWalletRead)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		if e != nil {
			return e
		}
		_, _, e = s.activeWallet(tx.Context(), tx, q.Body.PairingID, q.Body.WalletID)
		return e
	})
	if e != nil {
		return out, e
	}
	out, _, e = s.call(ctx, h, a, q, model.WalletState, nil)
	if e != nil {
		return model.Result{}, e
	}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		_, st, e := s.activeWallet(c, tx, q.Body.PairingID, q.Body.WalletID)
		if e != nil {
			return e
		}
		if st.Binding.Version != q.Body.Version {
			return core.ErrVersionConflict
		}
		return nil
	}, out)
}
