package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type walletHandle struct {
	*purposeHandle
	service *WalletKeys
	lease   secretmodel.WalletUnlockLease
	borrow  walletKeyBorrow
	binding walletBorrowBinding
}

var _ secretmodel.WalletKeyHandle = (*walletHandle)(nil)

func newWalletHandle(parent context.Context, s *WalletKeys, lease secretmodel.WalletUnlockLease, borrow walletKeyBorrow, binding walletBorrowBinding) *walletHandle {
	h := &walletHandle{service: s, lease: lease, borrow: borrow, binding: binding}
	h.purposeHandle = newPurposeHandle(parent, borrow.Context(), binding.expiresAt, binding.data, binding.purposes, h.derive, borrow.release)
	return h
}

func (h *walletHandle) Ref() domaincore.WalletRef {
	return domaincore.WalletRef{InstanceID: h.Scope().InstanceID, WalletID: h.Scope().WalletID}
}

func (h *walletHandle) derive(purpose secretmodel.SecretPurpose, result *secretmodel.SecretBytes) error {
	current, err := h.service.read(h.ctx, h.Ref(), false)
	if err != nil {
		return err
	}
	if err = h.service.checkBorrow(h.ctx, h.lease, h.binding, h.borrow, current); err != nil {
		return err
	}
	err = h.borrow.use(h.ctx, func(key secretmodel.SecretBytes) error {
		if key.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrWalletLocked
		}
		var e error
		*result, e = h.service.deriver.Derive(key, h.binding.data, purpose)
		if e != nil {
			return e
		}
		if result.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		return nil
	})
	if err != nil {
		return err
	}
	// A credential CAS may race the derivation. Reject the result if it changed;
	// activation and revocation also cancel outstanding borrows.
	latest, err := h.service.read(h.ctx, h.Ref(), false)
	if err != nil {
		return err
	}
	return h.service.checkBorrow(h.ctx, h.lease, h.binding, h.borrow, latest)
}
