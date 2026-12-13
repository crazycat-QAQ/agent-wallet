// Package backupkey implements the local raw32 backup-key protector.
package backupkey

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"io"
)

type Local struct{}

func (Local) Supports(ref wallet.BackupProtection) bool { return ref.IsRaw32() }
func (reg Local) Open(ctx context.Context, ref wallet.BackupProtection, input secret.SecretBytes) (port.BackupKeyProtector, error) {
	if ctx == nil || !reg.Supports(ref) {
		return nil, core.ErrAuthorizationUnavailable
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	var held secret.SecretBytes
	e := input.Use(func(raw []byte) error {
		id, e := wallet.RawRecoveryID(raw)
		if e != nil || hex.EncodeToString(id[:]) != ref.KeyRef {
			return core.ErrAuthenticationFailed
		}
		held, e = secret.NewSecretBytes(raw)
		return e
	})
	if e != nil {
		return nil, e
	}
	return &localProtector{ref, held}, nil
}

type localProtector struct {
	ref wallet.BackupProtection
	key secret.SecretBytes
}

func (p *localProtector) Ref() wallet.BackupProtection { return p.ref }
func (p *localProtector) Close()                       { p.key.Destroy() }
func (p *localProtector) withAEAD(ctx context.Context, v port.BackupWrapContext, fn func(cipher.AEAD) error) error {
	if ctx == nil || len(v.AAD) == 0 {
		return core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	return p.key.Use(func(raw []byte) error {
		var derived [32]byte
		defer clear(derived[:])
		if _, e := io.ReadFull(hkdf.New(sha256.New, raw, v.Salt[:], []byte("walletd/cmp-recovery-wrap-key/v1")), derived[:]); e != nil {
			return core.ErrRecoveryPackageInvalid
		}
		a, e := chacha20poly1305.NewX(derived[:])
		if e != nil {
			return core.ErrRecoveryPackageInvalid
		}
		return fn(a)
	})
}
func (p *localProtector) Wrap(ctx context.Context, v port.BackupWrapContext, dek secret.SecretBytes) ([]byte, error) {
	if dek.Len() != 32 {
		return nil, core.ErrInvalidArgument
	}
	var out []byte
	e := p.withAEAD(ctx, v, func(a cipher.AEAD) error {
		return dek.Use(func(raw []byte) error { out = a.Seal(nil, v.Nonce[:], raw, v.AAD); return nil })
	})
	return out, e
}
func (p *localProtector) Unwrap(ctx context.Context, v port.BackupWrapContext, wrapped []byte) (secret.SecretBytes, error) {
	var out secret.SecretBytes
	if len(wrapped) != 48 {
		return out, core.ErrRecoveryPackageInvalid
	}
	e := p.withAEAD(ctx, v, func(a cipher.AEAD) error {
		raw, e := a.Open(nil, v.Nonce[:], wrapped, v.AAD)
		defer clear(raw)
		if e != nil || len(raw) != 32 {
			return core.ErrRecoveryPackageInvalid
		}
		out, e = secret.NewSecretBytes(raw)
		return e
	})
	return out, e
}
