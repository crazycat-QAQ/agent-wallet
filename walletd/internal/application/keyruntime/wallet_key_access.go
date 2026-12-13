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
type walletKeyAccess interface {
	borrow(context.Context, secretmodel.WalletUnlockLease) (walletKeyBorrow, error)
}

type walletKeyBorrow interface {
	binding() walletBorrowBinding
	Context() context.Context
	use(context.Context, func(secretmodel.SecretBytes) error) error
	release()
}

type walletBorrowBinding struct {
	lease               secretmodel.WalletUnlockLease
	data                secretmodel.DataKeyContext
	credentialVersion   domaincore.StateVersion
	walletVersion       domaincore.StateVersion
	issuedAt, expiresAt time.Time
	purposes            []secretmodel.SecretPurpose
}

func (b walletBorrowBinding) clone() walletBorrowBinding {
	b.purposes = slices.Clone(b.purposes)
	return b
}

type lockedWalletAccess struct{}

func (lockedWalletAccess) borrow(context.Context, secretmodel.WalletUnlockLease) (walletKeyBorrow, error) {
	return nil, domaincore.ErrWalletLocked
}

func validateWalletLeaseIdentity(ref domaincore.WalletRef, l secretmodel.WalletUnlockLease) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if l.Ref != ref {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

func (s *WalletKeys) checkBorrow(ctx context.Context, lease secretmodel.WalletUnlockLease, b walletBorrowBinding, borrow walletKeyBorrow, current walletKeySnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if borrow.Context() == nil || borrow.Context().Err() != nil {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	now := s.now()
	v, isCached := borrow.(*cachedWalletBorrow)
	recovery := isCached && v.entry.mpc != nil && v.entry.mpc.recovery
	if current.parent.State != domaincore.InstanceInitialized || current.keyAccess(recovery) != nil || b.walletVersion != current.wallet.Version || b.lease != lease || b.data != current.binding() || b.credentialVersion != current.version || b.issuedAt.IsZero() || b.issuedAt.After(now) || !b.expiresAt.After(b.issuedAt) || !now.Before(b.expiresAt) {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	if v, ok := borrow.(*cachedWalletBorrow); ok && v.entry.mpc != nil {
		if err := v.entry.mpc.validate(ctx, s.store); err != nil {
			return err
		}
	}
	if len(b.purposes) > 5 || len(b.purposes) == 0 {
		invalidateKeyBorrow(borrow)
		return domaincore.ErrInvalidLease
	}
	for i, p := range b.purposes {
		if p.ScopeKind() != secretmodel.ScopeWallet || slices.Contains(b.purposes[:i], p) {
			invalidateKeyBorrow(borrow)
			return domaincore.ErrInvalidLease
		}
	}
	return nil
}
