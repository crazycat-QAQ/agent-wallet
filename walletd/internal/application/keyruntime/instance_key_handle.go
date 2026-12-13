package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type instanceHandle struct {
	*purposeHandle
	service *InstanceKeys
	lease   secretmodel.InstanceUnlockLease
	borrow  instanceKeyBorrow
	binding instanceBorrowBinding
}

var _ secretmodel.InstanceKeyHandle = (*instanceHandle)(nil)

func newInstanceHandle(parent context.Context, s *InstanceKeys, lease secretmodel.InstanceUnlockLease, borrow instanceKeyBorrow, binding instanceBorrowBinding) *instanceHandle {
	h := &instanceHandle{service: s, lease: lease, borrow: borrow, binding: binding}
	h.purposeHandle = newPurposeHandle(parent, borrow.Context(), binding.expiresAt, binding.data, binding.purposes, h.derive, borrow.release)
	return h
}

func (h *instanceHandle) InstanceID() domaincore.InstanceID { return h.Scope().InstanceID }

func (h *instanceHandle) derive(purpose secretmodel.SecretPurpose, result *secretmodel.SecretBytes) error {
	current, err := h.service.read(h.ctx, h.InstanceID(), false)
	if err != nil {
		return err
	}
	if err = h.service.checkBorrow(h.ctx, h.lease, h.binding, h.borrow, current); err != nil {
		return err
	}
	err = h.borrow.use(h.ctx, func(key secretmodel.SecretBytes) error {
		if key.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrInstanceSealed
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
	latest, err := h.service.read(h.ctx, h.InstanceID(), false)
	if err != nil {
		return err
	}
	return h.service.checkBorrow(h.ctx, h.lease, h.binding, h.borrow, latest)
}
