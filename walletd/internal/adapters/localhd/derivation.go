package localhd

import (
	"context"
	"errors"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// BIP32Deriver has no configurable algorithm, network or serialization mode.
type BIP32Deriver struct{}

var _ walletports.BIP32Deriver = BIP32Deriver{}

func (BIP32Deriver) OpenRoot(ctx context.Context, binding walletmodel.RootKeyBinding, expected walletmodel.LocalHDRootIdentity, seed secretmodel.SecretBytes, guard walletports.HDKeyGuard) (result walletmodel.RootKeyHandle, err error) {
	if ctx == nil || binding.Validate() != nil || expected.Validate() != nil || guard == nil || guard.Context() == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	var root *hdkeychain.ExtendedKey
	var handle *rootKeyHandle
	accepted := false
	defer func() {
		err = hdError(err)
		if !accepted {
			// Once installed, the lifetime is the sole owner of SDK clearing,
			// including panic/Goexit during the final guard check. Never race
			// its cancellation callback with a second direct root.Zero.
			if handle != nil {
				handle.Destroy()
				<-handle.Cleared()
			} else if root != nil {
				root.Zero()
			}
		}
	}()
	if err = guard.Check(ctx); err != nil {
		return nil, err
	}
	err = seed.Use(func(raw []byte) error {
		var e error
		// The crypto layer accepts standard BIP-32 seed lengths for its vectors;
		// the persisted BIP-39 runtime requires exactly 64 bytes before this call.
		root, e = hdkeychain.NewMaster(raw, &chaincfg.MainNetParams)
		if e != nil || root == nil {
			return domaincore.ErrKeyDerivation
		}
		actual, e := publicIdentity(root)
		if e != nil {
			return e
		}
		if actual != expected {
			return domaincore.ErrSecretAuthentication
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	if err = guard.Check(ctx); err != nil {
		return nil, err
	}
	handle = &rootKeyHandle{hdKeyLife: newHDKeyLife(ctx, root, guard), binding: binding, identity: expected}
	if err = handle.check(ctx); err != nil {
		return nil, err
	}
	accepted = true
	return handle, nil
}

func (BIP32Deriver) DerivePublic(ctx context.Context, handle walletmodel.RootKeyHandle, path walletmodel.DerivationPath) (result walletmodel.DerivedPublicKey, err error) {
	defer func() {
		err = hdError(err)
		if err != nil {
			result = walletmodel.DerivedPublicKey{}
		}
	}()
	h, ok := handle.(*rootKeyHandle)
	if !ok || h == nil || path.Validate() != nil {
		return result, domaincore.ErrInvalidArgument
	}
	key, err := h.begin(ctx)
	if err != nil {
		return result, err
	}
	defer h.end()
	if err = h.check(ctx); err != nil {
		return result, err
	}
	node, owned, err := derivePath(ctx, h.hdKeyLife, key, path, standardChild)
	if err != nil {
		return result, err
	}
	if owned {
		defer node.Zero()
	}
	public, err := publicIdentity(node)
	if err != nil {
		return result, err
	}
	if err = h.check(ctx); err != nil {
		return result, err
	}
	return walletmodel.DerivedPublicKey{Root: h.binding, Path: path, Curve: public.Curve, PublicKey: public.PublicKey}, nil
}

func (BIP32Deriver) DerivePrivateHandle(ctx context.Context, handle walletmodel.RootKeyHandle, path walletmodel.DerivationPath, use func(walletmodel.ChildKeyHandle) error) (err error) {
	defer func() { err = hdError(err) }()
	h, ok := handle.(*rootKeyHandle)
	if !ok || h == nil || path.Validate() != nil || path.IsRoot() || use == nil {
		return domaincore.ErrInvalidArgument
	}
	key, err := h.begin(ctx)
	if err != nil {
		return err
	}
	defer h.end()
	if err = h.check(ctx); err != nil {
		return err
	}
	node, _, err := derivePath(ctx, h.hdKeyLife, key, path, standardChild)
	if err != nil {
		return err
	}
	owned := true
	defer func() {
		if owned {
			node.Zero()
		}
	}()
	if _, err = publicIdentity(node); err != nil {
		return err
	}
	child := &childKeyHandle{hdKeyLife: newHDKeyLife(h.ctx, node, h.guard), binding: walletmodel.ChildKeyBinding{Root: h.binding, Path: path}}
	owned = false
	stop := context.AfterFunc(ctx, child.Destroy)
	defer func() { stop(); child.Destroy(); <-child.Cleared() }()
	if err = child.check(ctx); err != nil {
		return err
	}
	if err = use(child); err != nil {
		return err
	}
	return child.check(ctx)
}

func standardChild(parent *hdkeychain.ExtendedKey, index uint32) (*hdkeychain.ExtendedKey, error) {
	return parent.Derive(index)
}

// Exact indexes only: an invalid child fails the requested path. Silently
// skipping to another index would change the caller's approved key identity.
func derivePath(ctx context.Context, life *hdKeyLife, root *hdkeychain.ExtendedKey, path walletmodel.DerivationPath, derive func(*hdkeychain.ExtendedKey, uint32) (*hdkeychain.ExtendedKey, error)) (result *hdkeychain.ExtendedKey, owned bool, err error) {
	indices, err := path.Indices()
	if err != nil {
		return nil, false, err
	}
	node := root
	defer func() {
		if result == nil && node != root {
			node.Zero()
		}
	}()
	for _, index := range indices {
		if err := life.contexts(ctx); err != nil {
			return nil, false, err
		}
		child, e := derive(node, index)
		if e != nil || child == nil || child == node || child == root {
			if child != nil && child != node && child != root {
				child.Zero()
			}
			return nil, false, domaincore.ErrKeyDerivation
		}
		if node != root {
			node.Zero()
		}
		node = child
		// The pinned SDK can return a zero private child without an error.
		// Reject it at THIS level; a later descendant could otherwise become
		// nonzero and conceal that the requested BIP-32 path was invalid.
		if !validPrivateNode(node) {
			return nil, false, domaincore.ErrKeyDerivation
		}
	}
	if err := life.contexts(ctx); err != nil {
		return nil, false, err
	}
	return node, node != root, nil
}

func publicIdentity(key *hdkeychain.ExtendedKey) (result walletmodel.LocalHDRootIdentity, err error) {
	if !validPrivateNode(key) {
		return result, domaincore.ErrKeyDerivation
	}
	public, err := key.ECPubKey()
	if err != nil || public == nil {
		return result, domaincore.ErrKeyDerivation
	}
	encoded := public.SerializeCompressed()
	if _, err = ethcrypto.DecompressPubkey(encoded); err != nil {
		return result, domaincore.ErrKeyDerivation
	}
	chain := key.ChainCode()
	defer clear(chain)
	if len(encoded) != 33 || len(chain) != 32 {
		return result, domaincore.ErrKeyDerivation
	}
	result.Curve = walletmodel.LocalHDCurve
	copy(result.PublicKey[:], encoded)
	copy(result.ChainCode[:], chain)
	return result, nil
}

func validPrivateNode(key *hdkeychain.ExtendedKey) bool {
	if key == nil || !key.IsPrivate() {
		return false
	}
	private, err := key.ECPrivKey()
	if private != nil {
		defer private.Zero()
	}
	return err == nil && private != nil && !private.Key.IsZero()
}

func hdError(err error) error {
	if err == nil {
		return nil
	}
	for _, e := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return e
		}
	}
	var public domaincore.ErrorCode
	if errors.As(err, &public) && public.Valid() {
		return public
	}
	var secret domaincore.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret
	}
	return domaincore.ErrKeyDerivation
}
