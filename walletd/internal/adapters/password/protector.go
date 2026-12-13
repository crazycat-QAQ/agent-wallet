// Package password implements the fixed interactive data-key protector.
package password

import (
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"reflect"
	"sync"
)

// One in-flight KDF per process, across all Protector/Registry instances. It is
// not an account rate limiter or a hard Go heap quota. Never release early on
// cancellation: IDKey is synchronous and has no interruption API.
var kdfGate sync.Mutex

type PasswordProtector struct{}

type Registry struct{}

var _ cryptoports.KeyProtector = PasswordProtector{}

var _ cryptoports.KeyProtectorRegistry = Registry{}

func (Registry) Get(id string) (cryptoports.KeyProtector, error) {
	if id != secretmodel.ProtectorPassword {
		return nil, domaincore.ErrUnsupportedEnvelope
	}
	return PasswordProtector{}, nil
}

func (PasswordProtector) ProtectorID() string { return secretmodel.ProtectorPassword }

func (PasswordProtector) WrapKey(ctx context.Context, key secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
	return productionEngine().wrap(ctx, key, r)
}

func (PasswordProtector) UnwrapKey(ctx context.Context, w secretmodel.WrappedKeyMaterial, r secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
	return productionEngine().unwrap(ctx, w, r)
}

func (PasswordProtector) Health(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := secretmodel.DefaultArgon2idParameters().Validate(); err != nil {
		return err
	}
	var probe [32]byte
	defer clear(probe[:])
	n, err := (entropy.System{}).Read(probe[:])
	if err != nil || n != len(probe) {
		return domaincore.ErrEntropyFailure
	}
	if _, err := chacha20poly1305.NewX(probe[:]); err != nil {
		return domaincore.ErrSecretCipher
	}
	return ctx.Err()
}

type engine struct {
	entropy  cryptoports.EntropySource
	derive   func([]byte, []byte, secretmodel.Argon2idParameters) ([]byte, error)
	newAEAD  func([]byte) (cipher.AEAD, error)
	creation secretmodel.Argon2idParameters
}

func productionEngine() engine {
	return engine{entropy.System{}, deriveArgon2id, chacha20poly1305.NewX, secretmodel.DefaultArgon2idParameters()}
}

func deriveArgon2id(password, salt []byte, p secretmodel.Argon2idParameters) ([]byte, error) {
	return argon2.IDKey(password, salt, p.Iterations, p.MemoryKiB, p.Parallelism, uint32(p.KeyBytes)), nil
}

func (e engine) wrap(ctx context.Context, key secretmodel.SecretBytes, r secretmodel.WrapKeyRequest) (result secretmodel.WrappedKeyMaterial, err error) {
	complete := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if !complete || err != nil {
			clear(result.Ciphertext)
			clear(result.Salt)
			clear(result.Nonce)
			result = secretmodel.WrappedKeyMaterial{}
		}
	}()
	bound, hash, err := prepare(ctx, r.Context)
	if err != nil {
		return result, err
	}
	params, err := e.creation.MarshalBinary()
	if err != nil {
		return result, err
	}
	if r.Password.Len() > secretmodel.MaxPasswordBytes {
		return result, domaincore.ErrInvalidArgument
	}
	err = key.Use(func(raw []byte) error {
		if len(raw) != secretmodel.DataKeyBytes {
			return domaincore.ErrInvalidArgument
		}
		result = secretmodel.WrappedKeyMaterial{EnvelopeVersion: secretmodel.EnvelopeV1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: params, Salt: make([]byte, 16), Nonce: make([]byte, 24), ContextHash: hash}
		if err := e.fill(result.Salt); err != nil {
			return err
		}
		if err := e.fill(result.Nonce); err != nil {
			return err
		}
		additional := wrappingAAD(bound, result)
		return e.withKEK(ctx, r.Password, e.creation, result.Salt, func(a cipher.AEAD) error {
			result.Ciphertext = a.Seal(nil, result.Nonce, raw, additional)
			if len(result.Ciphertext) != secretmodel.DataKeyBytes+secretmodel.EnvelopeTagBytes {
				return domaincore.ErrSecretCipher
			}
			return nil
		})
	})
	if err != nil {
		return result, safeError(err)
	}
	complete = true
	return result, nil
}

func (e engine) unwrap(ctx context.Context, w secretmodel.WrappedKeyMaterial, r secretmodel.UnwrapKeyRequest) (result secretmodel.SecretBytes, err error) {
	complete := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if !complete || err != nil {
			result.Destroy()
			result = secretmodel.SecretBytes{}
		}
	}()
	bound, hash, err := prepare(ctx, r.Context)
	if err != nil {
		return result, err
	}
	if err = w.Validate(); err != nil {
		return result, err
	}
	// Shape/resource limits precede copies and KDF allocation. The snapshot is
	// then bounded and owned; callers must still avoid concurrent slice mutation.
	w = w.Clone()
	if subtle.ConstantTimeCompare(hash[:], w.ContextHash[:]) != 1 {
		return result, domaincore.ErrSecretAuthentication
	}
	p, err := secretmodel.ParseArgon2idParameters(w.KDFParameters)
	if err != nil {
		return result, err
	}
	additional := wrappingAAD(bound, w)
	err = e.withKEK(ctx, r.Password, p, w.Salt, func(a cipher.AEAD) error {
		var work [secretmodel.DataKeyBytes]byte
		defer clear(work[:])
		plain, openErr := a.Open(work[:0], w.Nonce, w.Ciphertext, additional)
		defer clear(plain)
		if openErr != nil {
			return domaincore.ErrSecretAuthentication
		}
		if len(plain) != secretmodel.DataKeyBytes {
			return domaincore.ErrSecretCipher
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		result, err = secretmodel.NewSecretBytes(plain)
		return err
	})
	if err != nil {
		return result, safeError(err)
	}
	complete = true
	return result, nil
}

func (e engine) withKEK(ctx context.Context, password secretmodel.SecretBytes, p secretmodel.Argon2idParameters, salt []byte, action func(cipher.AEAD) error) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if len(salt) != secretmodel.PasswordSaltBytes {
		return domaincore.ErrInvalidEnvelope
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if password.Len() > secretmodel.MaxPasswordBytes {
		return domaincore.ErrInvalidArgument
	}
	if !kdfGate.TryLock() {
		return domaincore.ErrProtectorBusy
	}
	defer kdfGate.Unlock()
	return password.Use(func(raw []byte) error {
		if len(raw) == 0 || len(raw) > secretmodel.MaxPasswordBytes {
			return domaincore.ErrInvalidArgument
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.derive == nil || e.newAEAD == nil {
			return domaincore.ErrKeyDerivation
		}
		kek, err := e.derive(raw, salt, p)
		defer clear(kek)
		if err != nil || len(kek) != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		a, err := e.newAEAD(kek)
		if err != nil || nilLike(a) {
			return domaincore.ErrSecretCipher
		}
		if a.NonceSize() != secretmodel.EnvelopeNonceBytes || a.Overhead() != secretmodel.EnvelopeTagBytes {
			return domaincore.ErrSecretCipher
		}
		if err := action(a); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func (e engine) fill(p []byte) error {
	if nilLike(e.entropy) {
		return domaincore.ErrEntropyFailure
	}
	n, err := e.entropy.Read(p)
	if err != nil || n != len(p) {
		clear(p)
		return domaincore.ErrEntropyFailure
	}
	return nil
}

func prepare(ctx context.Context, c secretmodel.KeyWrapContext) ([]byte, [32]byte, error) {
	if ctx == nil {
		return nil, [32]byte{}, domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, [32]byte{}, err
	}
	if err := c.Validate(); err != nil {
		return nil, [32]byte{}, err
	}
	if c.ProtectorID != secretmodel.ProtectorPassword {
		return nil, [32]byte{}, domaincore.ErrUnsupportedEnvelope
	}
	var b secretmodel.EncodedKeyWrapContext
	var err error
	if c.Scope.Kind == secretmodel.ScopeInstance {
		b, err = secretmodel.BuildInstanceKeyWrapContext(c)
	} else {
		b, err = secretmodel.BuildWalletKeyWrapContext(c)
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

// Authenticate both full scope context and the password-wrapper header. In
// particular a compatible KDF parameter edit cannot go unnoticed even if a
// provider implementation ever normalized parameters to an equivalent KEK.
func wrappingAAD(context []byte, w secretmodel.WrappedKeyMaterial) []byte {
	b := []byte("walletd/password-wrap/v1\x00")
	appendField := func(v []byte) { b = binary.BigEndian.AppendUint32(b, uint32(len(v))); b = append(b, v...) }
	appendField(context)
	b = binary.BigEndian.AppendUint32(b, uint32(w.EnvelopeVersion))
	for _, v := range []string{w.ProtectorID, w.ProtectorKeyID, string(w.WrapAlgorithm), w.KDF} {
		appendField([]byte(v))
	}
	appendField(w.KDFParameters)
	appendField(w.Salt)
	return b
}

func nilLike(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return r.IsNil()
	}
	return false
}

func safeError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var code domaincore.SecretErrorCode
	if errors.As(err, &code) && code.Valid() {
		return code
	}
	if errors.Is(err, domaincore.ErrInvalidArgument) {
		return domaincore.ErrInvalidArgument
	}
	if errors.Is(err, domaincore.ErrScopeMismatch) {
		return domaincore.ErrScopeMismatch
	}
	return domaincore.ErrSecretCipher
}
