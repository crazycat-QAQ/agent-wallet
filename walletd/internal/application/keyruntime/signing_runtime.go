package keyruntime

import (
	"context"
	"slices"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type signingRuntime struct{ access *walletDerivationAccess }

var _ signing.Runtime = (*signingRuntime)(nil)

func NewSigningRuntime(runtime *KeyRuntime, cipher cryptoports.EnvelopeCipher, opener walletports.LocalHDRootOpener) (signing.Runtime, error) {
	if runtime == nil || runtime.wallets == nil || runtime.cache == nil || cipher == nil || opener == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &signingRuntime{access: &walletDerivationAccess{runtime: runtime, cipher: cipher, opener: opener}}, nil
}

func signingDeriveRequest(q signingmodel.LocalHDSigningRequest) walletmodel.LocalHDDeriveRequest {
	return walletmodel.LocalHDDeriveRequest{Root: q.Input.Root, BackendID: q.Input.BackendID, Path: q.Input.DerivationPath, Lease: q.Lease}
}

func signingSnapshotMatches(v hdDerivationSnapshot, expected signingmodel.ApprovedSigningState) error {
	// Reuse the canonical public snapshot comparison without granting authority
	// from its fields. Caller authorization/gate checks are separate trusted ports.
	actual := expected
	actual.Instance, actual.Wallet, actual.Root = v.keys.parent, v.keys.wallet, v.root
	if actual.Validate() != nil || actual.CanonicalTime() != expected.CanonicalTime() {
		return domaincore.ErrSigningInputMismatch
	}
	return nil
}

func (r *signingRuntime) Check(ctx context.Context, q signingmodel.LocalHDSigningRequest, expected signingmodel.ApprovedSigningState) (err error) {
	defer func() { err = keyServiceError(err) }()
	if ctx == nil || q.Validate() != nil || expected.Validate() != nil || expected.Input != q.Input {
		return domaincore.ErrInvalidArgument
	}
	a := r.access
	k := a.runtime
	if err = k.checkScope(ctx, walletScope(q.Input.Root.Ref)); err != nil {
		return err
	}
	work, err := k.cache.startWorkFor(ctx, walletScope(q.Input.Root.Ref), true)
	if err != nil {
		return err
	}
	defer k.cache.finishWork(work)
	ctx, cancel := context.WithTimeout(work.ctx, keyHandleTimeout)
	defer cancel()
	borrow, err := k.wallets.access.borrow(ctx, q.Lease)
	if err != nil {
		return err
	}
	if borrow == nil {
		return domaincore.ErrWalletLocked
	}
	defer borrow.release()
	binding := borrow.binding().clone()
	if !slices.Contains(binding.purposes, secretmodel.PurposeSeed) {
		return domaincore.ErrInvalidLease
	}
	current, err := a.read(ctx, signingDeriveRequest(q))
	if err != nil {
		return err
	}
	if err = k.wallets.checkBorrow(ctx, q.Lease, binding, borrow, current.keys); err != nil {
		return err
	}
	if err = signingSnapshotMatches(current, expected); err != nil {
		return err
	}
	if err = k.checkRoot(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

func (r *signingRuntime) WithRoot(ctx context.Context, q signingmodel.LocalHDSigningRequest, expected signingmodel.ApprovedSigningState, use func(walletmodel.RootKeyHandle) error) error {
	if ctx == nil || use == nil {
		return domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, keyHandleTimeout)
	defer cancel()
	if err := r.Check(ctx, q, expected); err != nil {
		return err
	}
	return r.access.WithRoot(ctx, signingDeriveRequest(q), func(root walletmodel.RootKeyHandle) error {
		current, err := r.access.read(ctx, signingDeriveRequest(q))
		if err != nil {
			return err
		}
		if err = signingSnapshotMatches(current, expected); err != nil {
			return err
		}
		if err = use(root); err != nil {
			return err
		}
		current, err = r.access.read(ctx, signingDeriveRequest(q))
		if err != nil {
			return err
		}
		return signingSnapshotMatches(current, expected)
	})
}
