package wallet

import (
	"context"

	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// HDKeyGuard is supplied by the runtime, never by an API caller. Check rechecks
// the current server grant, durable binding and secret snapshot on every use.
type HDKeyGuard interface {
	Context() context.Context
	Check(context.Context) error
}

// LocalHDRootOpener is a trusted crypto boundary. It borrows caller-owned Seed
// synchronously; raw keys and third-party objects cannot leave the adapter.
type LocalHDRootOpener interface {
	OpenRoot(context.Context, walletmodel.RootKeyBinding, walletmodel.LocalHDRootIdentity, secretmodel.SecretBytes, HDKeyGuard) (walletmodel.RootKeyHandle, error)
}

type BIP32Deriver interface {
	LocalHDRootOpener
	DerivePublic(context.Context, walletmodel.RootKeyHandle, walletmodel.DerivationPath) (walletmodel.DerivedPublicKey, error)
	// The callback is synchronous. All retained copies are revoked before this
	// call returns, including error/panic/cancellation. No naked private getter.
	DerivePrivateHandle(context.Context, walletmodel.RootKeyHandle, walletmodel.DerivationPath, func(walletmodel.ChildKeyHandle) error) error
}

type LocalHDDerivationService interface {
	DerivePublic(context.Context, walletmodel.LocalHDDeriveRequest) (walletmodel.DerivedPublicKey, error)
	DerivePrivateHandle(context.Context, walletmodel.LocalHDDeriveRequest, func(walletmodel.ChildKeyHandle) error) error
}
