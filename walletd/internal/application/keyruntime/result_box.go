package keyruntime

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func (r *KeyRuntime) ResultRecipient(ctx context.Context, l secret.InstanceUnlockLease, pin pairing.RecipientRef) (out [32]byte, err error) {
	err = r.useOwnerRecipient(ctx, l, pin.Version, false, func(_ context.Context, _ identity.DeviceIdentity, raw secret.SecretBytes) error {
		return raw.Use(func(b []byte) error {
			k, e := ecdh.X25519().NewPrivateKey(b)
			if e != nil {
				return e
			}
			copy(out[:], k.PublicKey().Bytes())
			if pairing.OwnerRecipientID(out) != pin.KeyID {
				return core.ErrScopeMismatch
			}
			return nil
		})
	})
	return
}
func SealResult(pub [32]byte, info, plain []byte) ([]byte, error) {
	key, e := hpke.DHKEM(ecdh.X25519()).NewPublicKey(pub[:])
	if e != nil {
		return nil, e
	}
	return hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plain)
}
func (r *KeyRuntime) OpenResult(ctx context.Context, l secret.InstanceUnlockLease, pin pairing.RecipientRef, info, box []byte, use func([]byte) error) error {
	return r.useOwnerRecipient(ctx, l, pin.Version, false, func(_ context.Context, _ identity.DeviceIdentity, raw secret.SecretBytes) error {
		return raw.Use(func(b []byte) error {
			k, e := ecdh.X25519().NewPrivateKey(b)
			if e != nil {
				return e
			}
			if pairing.OwnerRecipientID([32]byte(k.PublicKey().Bytes())) != pin.KeyID {
				return core.ErrScopeMismatch
			}
			key, e := hpke.NewDHKEMPrivateKey(k)
			if e != nil {
				return e
			}
			plain, e := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, box)
			if e != nil {
				return core.ErrAuthenticationFailed
			}
			defer clear(plain)
			return use(plain)
		})
	})
}
