package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"slices"
	"time"
)

// Private KeyService-only boundary. A successful implementation must look up a
// server-issued token, never trust lease fields as permission, and lend material
// authenticated on unlock. It must check revocation on each use; Context cancels
// on revocation/cache loss. release invalidates only this borrow, not other
// handles or the shared cache, and must be safe alongside an in-flight use.
// KeyRuntime supplies the production cache. Standalone service factories remain
// deny-all until explicitly composed into a runtime.
type instanceKeyAccess interface {
	borrow(context.Context, secretmodel.InstanceUnlockLease) (instanceKeyBorrow, error)
}

type instanceKeyBorrow interface {
	binding() instanceBorrowBinding
	Context() context.Context
	use(context.Context, func(secretmodel.SecretBytes) error) error
	release()
}

type instanceBorrowBinding struct {
	lease               secretmodel.InstanceUnlockLease
	data                secretmodel.DataKeyContext
	credentialVersion   domaincore.StateVersion
	issuedAt, expiresAt time.Time
	purposes            []secretmodel.SecretPurpose
}

func (b instanceBorrowBinding) clone() instanceBorrowBinding {
	b.purposes = slices.Clone(b.purposes)
	return b
}

type sealedInstanceAccess struct{}

func (sealedInstanceAccess) borrow(context.Context, secretmodel.InstanceUnlockLease) (instanceKeyBorrow, error) {
	return nil, domaincore.ErrInstanceSealed
}

func validateLeaseIdentity(id domaincore.InstanceID, l secretmodel.InstanceUnlockLease) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if l.InstanceID != id {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

func (s *InstanceKeys) checkBorrow(ctx context.Context, lease secretmodel.InstanceUnlockLease, b instanceBorrowBinding, borrow instanceKeyBorrow, current instanceKeySnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if borrow.Context() == nil || borrow.Context().Err() != nil {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	now := s.now()
	if current.parent.State != domaincore.InstanceInitialized || b.lease != lease || b.data != current.binding() || b.credentialVersion != current.version || b.issuedAt.IsZero() || b.issuedAt.After(now) || (!b.expiresAt.IsZero() && (!b.expiresAt.After(b.issuedAt) || !now.Before(b.expiresAt))) {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	if len(b.purposes) > 3 || len(b.purposes) == 0 {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	for i, p := range b.purposes {
		if p.ScopeKind() != secretmodel.ScopeInstance || slices.Contains(b.purposes[:i], p) {
			invalidateKeyBorrow(borrow)
			return domaincore.ErrInvalidLease
		}
	}
	return nil
}
