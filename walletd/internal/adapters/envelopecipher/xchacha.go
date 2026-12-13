// Package envelopecipher implements the fixed, authenticated secret envelope.
package envelopecipher

import (
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"golang.org/x/crypto/chacha20poly1305"
	"reflect"
)

// XChaCha20Poly1305 has no runtime switches or injectable public constructor.
// The zero value fixes both the approved cipher and the system CSPRNG. Test
// entropy/primitive seams stay in the private engine, never in startup config.
type XChaCha20Poly1305 struct{}

var _ cryptoports.EnvelopeCipher = XChaCha20Poly1305{}

type engine struct {
	entropy cryptoports.EntropySource
	newAEAD func([]byte) (cipher.AEAD, error)
}

func productionEngine() engine { return engine{entropy.System{}, chacha20poly1305.NewX} }

func (XChaCha20Poly1305) Encrypt(ctx context.Context, plain secretmodel.SecretBytes, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	return productionEngine().encrypt(ctx, plain, aad, key)
}

func (XChaCha20Poly1305) Decrypt(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	return productionEngine().decrypt(ctx, e, aad, key)
}

func (c engine) encrypt(ctx context.Context, plain secretmodel.SecretBytes, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) (result secretmodel.EncryptedSecretEnvelope, err error) {
	completed := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if !completed || err != nil {
			clear(result.Nonce)
			clear(result.Ciphertext)
			result = secretmodel.EncryptedSecretEnvelope{}
		}
	}()
	additional, hash, err := prepare(ctx, aad, key)
	if err != nil {
		return result, err
	}
	err = plain.Use(func(raw []byte) error {
		if len(raw) == 0 || len(raw) > secretmodel.MaxSecretBytes {
			return domaincore.ErrInvalidArgument
		}
		return c.withPurposeKey(ctx, aad, key, func(a cipher.AEAD) error {
			var nonce [secretmodel.EnvelopeNonceBytes]byte
			defer clear(nonce[:])
			if nilLike(c.entropy) {
				return domaincore.ErrEntropyFailure
			}
			n, e := c.entropy.Read(nonce[:])
			if e != nil || n != len(nonce) {
				return domaincore.ErrEntropyFailure
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			sealed := a.Seal(nil, nonce[:], raw, additional)
			if len(sealed) != len(raw)+secretmodel.EnvelopeTagBytes {
				clear(sealed)
				return domaincore.ErrSecretCipher
			}
			result = secretmodel.EncryptedSecretEnvelope{EnvelopeVersion: aad.EnvelopeVersion, CipherAlgorithm: secretmodel.CipherXChaCha20Poly1305, DataKeyVersion: aad.DataKeyVersion, Purpose: aad.Secret.Type.Purpose(), Nonce: append([]byte(nil), nonce[:]...), Ciphertext: sealed, AADHash: hash}
			return nil
		})
	})
	if err != nil {
		return result, safeError(err, domaincore.ErrSecretCipher)
	}
	completed = true
	return result, nil
}

func (c engine) decrypt(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) (result secretmodel.SecretBytes, err error) {
	completed := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if !completed || err != nil {
			result.Destroy()
			result = secretmodel.SecretBytes{}
		}
	}()
	additional, hash, err := prepare(ctx, aad, key)
	if err != nil {
		return result, err
	}
	if err = e.Validate(); err != nil {
		return result, err
	}
	if e.EnvelopeVersion != aad.EnvelopeVersion || e.DataKeyVersion != aad.DataKeyVersion || e.Purpose != aad.Secret.Type.Purpose() || subtle.ConstantTimeCompare(e.AADHash[:], hash[:]) != 1 {
		return result, domaincore.ErrSecretAuthentication
	}
	err = c.withPurposeKey(ctx, aad, key, func(a cipher.AEAD) error {
		// Open may overwrite the destination even on failure. Own and clear its
		// complete backing buffer, never reuse caller ciphertext or plaintext.
		work := make([]byte, len(e.Ciphertext)-secretmodel.EnvelopeTagBytes)
		defer clear(work)
		plaintext, openErr := a.Open(work[:0], e.Nonce, e.Ciphertext, additional)
		defer clear(plaintext)
		if openErr != nil {
			return domaincore.ErrSecretAuthentication
		}
		if len(plaintext) != len(work) {
			return domaincore.ErrSecretCipher
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		result, err = secretmodel.NewSecretBytes(plaintext)
		return err
	})
	if err != nil {
		return result, safeError(err, domaincore.ErrSecretCipher)
	}
	completed = true
	return result, nil
}

func prepare(ctx context.Context, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) ([]byte, [32]byte, error) {
	if ctx == nil {
		return nil, [32]byte{}, domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, [32]byte{}, err
	}
	if err := aad.Validate(); err != nil {
		return nil, [32]byte{}, err
	}
	if err := checkHandle(aad, key); err != nil {
		return nil, [32]byte{}, err
	}
	var b secretmodel.EncodedSecretAAD
	var err error
	if aad.Secret.Scope.Kind == secretmodel.ScopeInstance {
		b, err = secretmodel.BuildInstanceSecretAAD(aad)
	} else {
		b, err = secretmodel.BuildWalletSecretAAD(aad)
	}
	if err != nil {
		return nil, [32]byte{}, err
	}
	raw, err := b.Bytes()
	if err != nil {
		return nil, [32]byte{}, err
	}
	hash, err := b.Hash()
	return raw, hash, err
}

func checkHandle(aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) error {
	if nilLike(key) {
		return domaincore.ErrInvalidArgument
	}
	if key.Scope() != aad.Secret.Scope || key.KeyVersion() != aad.DataKeyVersion {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

func (c engine) withPurposeKey(ctx context.Context, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle, action func(cipher.AEAD) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	derived, err := key.Derive(aad.Secret.Type.Purpose())
	defer derived.Destroy() // Also clean a broken Handle's material-plus-error result.
	if err != nil {
		return safeError(err, domaincore.ErrKeyDerivation)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkHandle(aad, key); err != nil {
		return err
	}
	return derived.Use(func(raw []byte) error {
		if len(raw) != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		if c.newAEAD == nil {
			return domaincore.ErrSecretCipher
		}
		a, err := c.newAEAD(raw)
		if err != nil || nilLike(a) {
			return domaincore.ErrSecretCipher
		}
		if a.NonceSize() != secretmodel.EnvelopeNonceBytes || a.Overhead() != secretmodel.EnvelopeTagBytes {
			return domaincore.ErrSecretCipher
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := action(a); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return checkHandle(aad, key)
	})
}

func nilLike(v any) bool {
	if v == nil {
		return true
	}
	switch r := reflect.ValueOf(v); r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func safeError(err error, fallback domaincore.SecretErrorCode) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var secret domaincore.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret
	}
	for _, expected := range []error{domaincore.ErrInvalidArgument, domaincore.ErrScopeMismatch} {
		if errors.Is(err, expected) {
			return expected
		}
	}
	return fallback
}
