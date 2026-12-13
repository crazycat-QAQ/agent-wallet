package keyruntime

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type ManagementPasswords struct{ r *KeyRuntime }

func NewManagementPasswords(r *KeyRuntime) (*ManagementPasswords, error) {
	if r == nil || r.wallets == nil || r.cache == nil {
		return nil, core.ErrInvalidArgument
	}
	return &ManagementPasswords{r}, nil
}

// Password authentication for a LOCKED wallet does not publish a WDK lease or
// alter metadata. The Owner workflow commits its CAS before ordinary Unlock.
func (a *ManagementPasswords) VerifyWalletPassword(ctx context.Context, ref core.WalletRef, version core.StateVersion, pwd secret.SecretBytes) (err error) {
	defer func() { err = keyServiceError(err) }()
	if ctx == nil || ref.Validate() != nil || version == 0 || pwd.Len() == 0 {
		return core.ErrInvalidArgument
	}
	r := a.r
	if err = r.checkScope(ctx, walletScope(ref)); err != nil {
		return err
	}
	work, err := r.cache.startWorkFor(ctx, walletScope(ref), true)
	if err != nil {
		return err
	}
	defer r.cache.finishWork(work)
	ctx, cancel := context.WithTimeout(work.ctx, walletKeyTimeout)
	defer cancel()
	if err = r.checkRoot(ctx); err != nil {
		return err
	}
	before, err := r.wallets.read(ctx, ref, false)
	if err != nil {
		return err
	}
	if before.wallet.Version != version || before.wallet.Mode != core.WalletLocalHD || before.wallet.State != core.WalletLocked && before.wallet.State != core.WalletActive {
		return core.ErrInvalidTransition
	}
	p, err := selectKeyProtector(r.wallets.protectors, before.envelope.WrappedWDK.ProtectorID, pwd)
	if err != nil {
		return err
	}
	key, err := p.UnwrapKey(ctx, before.envelope.WrappedWDK, secret.UnwrapKeyRequest{Password: pwd, Context: walletWrapContext(before.parent, ref, before.envelope.DataKeyVersion, before.envelope.WrappedWDK.ProtectorID)})
	defer func() { key.Destroy(); <-key.Cleared() }()
	if err != nil {
		return err
	}
	if key.Len() != secret.DataKeyBytes {
		return core.ErrSecretCipher
	}
	current, err := r.wallets.read(ctx, ref, false)
	if err != nil {
		return err
	}
	if current.wallet != before.wallet || current.parent != before.parent || current.version != before.version || current.binding() != before.binding() {
		return core.ErrInvalidLease
	}
	if err = r.checkRoot(ctx); err != nil {
		return err
	}
	return ctx.Err()
}
