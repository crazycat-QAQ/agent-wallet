package identity

import (
	"context"
	"crypto/ed25519"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"reflect"
	"sync"
)

// Ed25519 is stateless apart from an immutable, trusted CanonicalCodec.
// Bootstrap supplies the fixed production codec. Tests may inject failures;
// an arbitrary hostile implementation inside the process is not a trust boundary.
type Ed25519 struct{ codec protocolports.CanonicalCodec }

var _ protocolports.IdentitySignatures = (*Ed25519)(nil)

func New(codec protocolports.CanonicalCodec) (*Ed25519, error) {
	if codec == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	v := reflect.ValueOf(codec)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		if v.IsNil() {
			return nil, domaincore.ErrInvalidArgument
		}
	}
	return &Ed25519{codec: codec}, nil
}

func (a *Ed25519) available() error {
	if a == nil || a.codec == nil {
		return domaincore.ErrIdentityUnavailable
	}
	return nil
}

func (a *Ed25519) ready(ctx context.Context) error {
	if err := a.available(); err != nil {
		return err
	}
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	return ctx.Err()
}

func (a *Ed25519) ParsePublicKey(raw []byte) (identitymodel.IdentityPublicKey, error) {
	if err := a.available(); err != nil {
		return identitymodel.IdentityPublicKey{}, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return identitymodel.IdentityPublicKey{}, domaincore.ErrInvalidIdentityPublicKey
	}
	key := identitymodel.IdentityPublicKey(raw)
	if err := validatePublicKey(key); err != nil {
		return identitymodel.IdentityPublicKey{}, err
	}
	return key, nil
}

func (a *Ed25519) KeyID(key identitymodel.IdentityPublicKey) (identitymodel.SigningKeyID, error) {
	if err := a.available(); err != nil {
		return identitymodel.SigningKeyID{}, err
	}
	if err := validatePublicKey(key); err != nil {
		return identitymodel.SigningKeyID{}, err
	}
	return keyID(key), nil
}

// The callback is private and synchronous; production never retains privateKey.
// It is also a test seam for cancellation/destruction/panic/Goexit cleanup.
// Expanded key buffers owned here are cleared. Standard-library internal weak
// caches and GC/stack copies have no explicit erasure API and are not covered.
func useDeviceSeed(ctx context.Context, seed secretmodel.SecretBytes, fn func(ed25519.PrivateKey, identitymodel.IdentityPublicKey) error) error {
	if ctx == nil || fn == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if seed.Len() != identitymodel.DeviceIdentitySeedBytes {
		return domaincore.ErrIdentityKeyUnavailable
	}
	err := seed.Use(func(raw []byte) error {
		if len(raw) != ed25519.SeedSize {
			return domaincore.ErrIdentityKeyUnavailable
		}
		privateKey := ed25519.NewKeyFromSeed(raw)
		defer clear(privateKey)
		publicKey := identitymodel.IdentityPublicKey(privateKey[ed25519.SeedSize:])
		if validatePublicKey(publicKey) != nil {
			return domaincore.ErrIdentityOperationFailed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(privateKey, publicKey)
	})
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	switch err {
	case nil, domaincore.ErrIdentityKeyMismatch, domaincore.ErrIdentityOperationFailed:
		return err
	case domaincore.ErrSecretDestroyed, domaincore.ErrSecretInUse, domaincore.ErrIdentityKeyUnavailable:
		return domaincore.ErrIdentityKeyUnavailable
	default:
		return domaincore.ErrIdentityOperationFailed
	}
}

func (a *Ed25519) PublicKeyFromDeviceSeed(ctx context.Context, seed secretmodel.SecretBytes) (result identitymodel.IdentityPublicKey, err error) {
	defer func() {
		if err != nil {
			result = identitymodel.IdentityPublicKey{}
		}
	}()
	if err = a.ready(ctx); err != nil {
		return result, err
	}
	err = useDeviceSeed(ctx, seed, func(_ ed25519.PrivateKey, key identitymodel.IdentityPublicKey) error { result = key; return nil })
	return result, err
}

func checkedDigest(ctx context.Context, digest identitymodel.MessageDigest, err error) (identitymodel.MessageDigest, error) {
	if cancelled := ctx.Err(); cancelled != nil {
		return identitymodel.MessageDigest{}, cancelled
	}
	if err != nil || digest == (identitymodel.MessageDigest{}) {
		return identitymodel.MessageDigest{}, domaincore.ErrIdentityOperationFailed
	}
	return digest, nil
}

func (a *Ed25519) SignPeerEnvelope(ctx context.Context, seed secretmodel.SecretBytes, message identitymodel.PeerEnvelope) (result identitymodel.SignedPeerEnvelope, err error) {
	defer func() {
		if err != nil {
			result = identitymodel.SignedPeerEnvelope{}
		}
	}()
	if err = a.ready(ctx); err != nil {
		return result, err
	}
	if err = message.Validate(); err != nil {
		return result, err
	}
	digest, err := a.codec.HashPeerEnvelope(message)
	digest, err = checkedDigest(ctx, digest, err)
	if err != nil {
		return result, err
	}
	err = useDeviceSeed(ctx, seed, func(privateKey ed25519.PrivateKey, publicKey identitymodel.IdentityPublicKey) error {
		if keyID(publicKey) != message.Header.KeyID {
			return domaincore.ErrIdentityKeyMismatch
		}
		// Pure Ed25519 signs the 32-byte protocol digest as its message. This is
		// not the Ed25519ph SHA-512 variant, nor an arbitrary-digest signing API.
		signature := ed25519.Sign(privateKey, digest[:])
		defer clear(signature)
		if len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey[:], digest[:], signature) {
			return domaincore.ErrIdentityOperationFailed
		}
		result = identitymodel.SignedPeerEnvelope{Message: message, Signature: identitymodel.MessageSignature(signature)}
		return nil
	})
	return result, err
}

// This scope belongs to one Agent API call. Cache only the mathematical signature
// result. Credential status, expiry, wallet scope and replay are checked by callers.
type agentSignatureScopeKey struct{}
type verifiedSignature struct {
	Public    identitymodel.IdentityPublicKey
	Digest    identitymodel.MessageDigest
	Signature identitymodel.MessageSignature
}
type agentSignatureScope struct {
	mu       sync.Mutex
	verified [2]verifiedSignature // The original preparation and its confirmation.
	count    int
}

func WithAgentSignatureScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, agentSignatureScopeKey{}, new(agentSignatureScope))
}
func (s *agentSignatureScope) verify(v verifiedSignature) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.verified[:s.count] {
		if old == v {
			return true
		}
	}
	if !ed25519.Verify(v.Public[:], v.Digest[:], v.Signature[:]) {
		return false
	}
	if s.count < len(s.verified) {
		s.verified[s.count] = v
		s.count++
	}
	return true
}

func (a *Ed25519) verify(ctx context.Context, publicKey identitymodel.IdentityPublicKey, header identitymodel.MessageHeader, signature identitymodel.MessageSignature, hash func() (identitymodel.MessageDigest, error)) error {
	if err := validatePublicKey(publicKey); err != nil {
		return err
	}
	if keyID(publicKey) != header.KeyID {
		return domaincore.ErrIdentityKeyMismatch
	}
	digest, err := hash()
	digest, err = checkedDigest(ctx, digest, err)
	if err != nil {
		return err
	}
	var valid bool
	if scope, ok := ctx.Value(agentSignatureScopeKey{}).(*agentSignatureScope); ok && header.Domain == identitymodel.DomainAgentRequest {
		valid = scope.verify(verifiedSignature{publicKey, digest, signature})
	} else {
		valid = ed25519.Verify(publicKey[:], digest[:], signature[:])
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !valid {
		return domaincore.ErrIdentitySignatureInvalid
	}
	return nil
}

func (a *Ed25519) VerifyAgentRequest(ctx context.Context, key identitymodel.IdentityPublicKey, request identitymodel.SignedAgentRequest) error {
	if err := a.ready(ctx); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	return a.verify(ctx, key, request.Message.Header, request.Signature, func() (identitymodel.MessageDigest, error) { return a.codec.HashAgentRequest(request.Message) })
}

func (a *Ed25519) VerifyOwnerCommand(ctx context.Context, key identitymodel.IdentityPublicKey, command identitymodel.SignedOwnerCommand) error {
	if err := a.ready(ctx); err != nil {
		return err
	}
	if err := command.Validate(); err != nil {
		return err
	}
	return a.verify(ctx, key, command.Message.Header, command.Signature, func() (identitymodel.MessageDigest, error) { return a.codec.HashOwnerCommand(command.Message) })
}

func (a *Ed25519) VerifyRecoveryCommand(ctx context.Context, key identitymodel.IdentityPublicKey, command identitymodel.SignedRecoveryCommand) error {
	if err := a.ready(ctx); err != nil {
		return err
	}
	if err := command.Validate(); err != nil {
		return err
	}
	return a.verify(ctx, key, command.Message.Header, command.Signature, func() (identitymodel.MessageDigest, error) { return a.codec.HashRecoveryCommand(command.Message) })
}

func (a *Ed25519) VerifyPeerEnvelope(ctx context.Context, key identitymodel.IdentityPublicKey, envelope identitymodel.SignedPeerEnvelope) error {
	if err := a.ready(ctx); err != nil {
		return err
	}
	if err := envelope.Validate(); err != nil {
		return err
	}
	return a.verify(ctx, key, envelope.Message.Header, envelope.Signature, func() (identitymodel.MessageDigest, error) { return a.codec.HashPeerEnvelope(envelope.Message) })
}
