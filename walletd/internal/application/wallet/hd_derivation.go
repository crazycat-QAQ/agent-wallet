package wallet

import (
	"context"
	"sync/atomic"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

// DerivationRuntime owns Seed access and root lifetime. The wallet use case
// receives only an opaque, call-scoped capability, never Seed/WDK/cache state.
type DerivationRuntime interface {
	WithRoot(context.Context, walletmodel.LocalHDDeriveRequest, func(walletmodel.RootKeyHandle) error) error
}

type LocalHDDerivation struct {
	runtime DerivationRuntime
	deriver walletports.BIP32Deriver
}

var _ walletports.LocalHDDerivationService = (*LocalHDDerivation)(nil)

func NewLocalHDDerivation(runtime DerivationRuntime, deriver walletports.BIP32Deriver) (*LocalHDDerivation, error) {
	if runtime == nil || deriver == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &LocalHDDerivation{runtime: runtime, deriver: deriver}, nil
}

func (s *LocalHDDerivation) DerivePublic(ctx context.Context, q walletmodel.LocalHDDeriveRequest) (result walletmodel.DerivedPublicKey, err error) {
	defer func() {
		err = creationError(err)
		if err != nil {
			result = walletmodel.DerivedPublicKey{}
		}
	}()
	if s == nil || s.runtime == nil || s.deriver == nil || ctx == nil || q.Validate() != nil {
		return result, domaincore.ErrInvalidArgument
	}
	var invoked, reentered, completed atomic.Bool
	err = s.runtime.WithRoot(ctx, q, func(root walletmodel.RootKeyHandle) error {
		if !invoked.CompareAndSwap(false, true) {
			reentered.Store(true)
			return domaincore.ErrKeyDerivation
		}
		if root == nil || root.RootBinding() != q.Root {
			return domaincore.ErrScopeMismatch
		}
		var e error
		result, e = s.deriver.DerivePublic(ctx, root, q.Path)
		if e == nil && (result.Validate() != nil || result.Root != q.Root || result.Path != q.Path) {
			return domaincore.ErrKeyDerivation
		}
		if e == nil {
			completed.Store(true)
		}
		return e
	})
	if err == nil && (!completed.Load() || reentered.Load()) {
		err = domaincore.ErrKeyDerivation
	}
	return result, err
}

func (s *LocalHDDerivation) DerivePrivateHandle(ctx context.Context, q walletmodel.LocalHDDeriveRequest, use func(walletmodel.ChildKeyHandle) error) (err error) {
	defer func() { err = creationError(err) }()
	if s == nil || s.runtime == nil || s.deriver == nil || ctx == nil || q.Validate() != nil || q.Path.IsRoot() || use == nil {
		return domaincore.ErrInvalidArgument
	}
	var rootInvoked, childInvoked, reentered, childCompleted, completed atomic.Bool
	err = s.runtime.WithRoot(ctx, q, func(root walletmodel.RootKeyHandle) error {
		if !rootInvoked.CompareAndSwap(false, true) {
			reentered.Store(true)
			return domaincore.ErrKeyDerivation
		}
		if root == nil || root.RootBinding() != q.Root {
			return domaincore.ErrScopeMismatch
		}
		e := s.deriver.DerivePrivateHandle(ctx, root, q.Path, func(child walletmodel.ChildKeyHandle) error {
			if !childInvoked.CompareAndSwap(false, true) {
				reentered.Store(true)
				return domaincore.ErrKeyDerivation
			}
			if child == nil || child.ChildBinding() != (walletmodel.ChildKeyBinding{Root: q.Root, Path: q.Path}) {
				return domaincore.ErrScopeMismatch
			}
			if e := use(child); e != nil {
				return e
			}
			childCompleted.Store(true)
			return nil
		})
		if e == nil && childCompleted.Load() && !reentered.Load() {
			completed.Store(true)
		}
		return e
	})
	if err == nil && (!completed.Load() || reentered.Load()) {
		err = domaincore.ErrKeyDerivation
	}
	return err
}
