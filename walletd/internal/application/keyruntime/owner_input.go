package keyruntime

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Called only after the per-action Owner proof has been checked. Neither
// the recipient private key nor the decrypted inputs leave the borrowed call.
func (r *KeyRuntime) OpenOwnerInput(ctx context.Context, l secret.InstanceUnlockLease, pin p.RecipientRef, info, ct []byte, use func(context.Context, secret.SecretBytes, secret.SecretBytes) error) error {
	return r.openOwnerInput(ctx, l, pin, info, ct, 32, use)
}

func (r *KeyRuntime) OpenProtectorInput(ctx context.Context, l secret.InstanceUnlockLease, pin p.RecipientRef, info, ct []byte, use func(context.Context, secret.SecretBytes, secret.SecretBytes) error) error {
	return r.openOwnerInput(ctx, l, pin, info, ct, secret.MaxPasswordBytes, use)
}

func (r *KeyRuntime) openOwnerInput(ctx context.Context, l secret.InstanceUnlockLease, pin p.RecipientRef, info, ct []byte, secondMax int, use func(context.Context, secret.SecretBytes, secret.SecretBytes) error) error {
	if use == nil || len(info) == 0 || len(ct) < 48 || len(ct) > 32+16+4+secret.MaxPasswordBytes+secondMax {
		return core.ErrInvalidMessageEncoding
	}
	return r.useOwnerRecipient(ctx, l, pin.Version, false, func(c context.Context, _ identity.DeviceIdentity, key secret.SecretBytes) error {
		var plain []byte
		e := key.Use(func(seed []byte) error {
			sk, e := ecdh.X25519().NewPrivateKey(seed)
			if e != nil || p.OwnerRecipientID([32]byte(sk.PublicKey().Bytes())) != pin.KeyID {
				return core.ErrAuthenticationFailed
			}
			priv, e := hpke.NewDHKEMPrivateKey(sk)
			if e != nil {
				return core.ErrAuthenticationFailed
			}
			plain, e = hpke.Open(priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, ct)
			if e != nil {
				return core.ErrAuthenticationFailed
			}
			return nil
		})
		key.Destroy()
		defer clear(plain)
		if e != nil {
			return e
		}
		if len(plain) < 4 {
			return core.ErrInvalidMessageEncoding
		}
		n := int(binary.BigEndian.Uint16(plain))
		if n > 1024 || len(plain) < n+4 {
			return core.ErrInvalidMessageEncoding
		}
		k := int(binary.BigEndian.Uint16(plain[2+n:]))
		if k > secondMax || len(plain) != 4+n+k {
			return core.ErrInvalidMessageEncoding
		}
		var pw, rk secret.SecretBytes
		if n > 0 {
			pw, e = secret.NewSecretBytes(plain[2 : 2+n])
			if e != nil {
				return e
			}
			defer pw.Destroy()
		}
		if k > 0 {
			rk, e = secret.NewSecretBytes(plain[4+n:])
			if e != nil {
				return e
			}
			defer rk.Destroy()
		}
		clear(plain)
		if e = c.Err(); e != nil {
			return e
		}
		return use(c, pw, rk)
	})
}
