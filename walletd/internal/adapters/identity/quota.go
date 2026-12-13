package identity

import (
	"context"
	"crypto/ed25519"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type AuthorizationSignatures struct{ codec protocol.AuthorizationCodec }

func NewAuthorizationSignatures(c protocol.AuthorizationCodec) (*AuthorizationSignatures, error) {
	if c == nil {
		return nil, core.ErrInvalidArgument
	}
	return &AuthorizationSignatures{c}, nil
}
func (s *AuthorizationSignatures) SignAuthorization(ctx context.Context, seed secretmodel.SecretBytes, r quota.AuthorizationReceipt) (out quota.SignedAuthorization, err error) {
	defer func() {
		if err != nil {
			out = quota.SignedAuthorization{}
		}
	}()
	if s == nil || s.codec == nil || ctx == nil || r.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	h, err := s.codec.HashAuthorization(r)
	if err != nil {
		return out, err
	}
	err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, public identity.IdentityPublicKey) error {
		if keyID(public) != r.Authority.KeyID {
			return core.ErrIdentityKeyMismatch
		}
		sig := ed25519.Sign(private, h[:])
		defer clear(sig)
		if !ed25519.Verify(public[:], h[:], sig) {
			return core.ErrIdentityOperationFailed
		}
		out = quota.SignedAuthorization{Receipt: r, Signature: identity.MessageSignature(sig)}
		return nil
	})
	return
}
func (s *AuthorizationSignatures) VerifyAuthorization(ctx context.Context, key identity.IdentityPublicKey, r quota.SignedAuthorization) error {
	if s == nil || s.codec == nil || ctx == nil || r.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if validatePublicKey(key) != nil || keyID(key) != r.Receipt.Authority.KeyID {
		return core.ErrIdentityKeyMismatch
	}
	h, e := s.codec.HashAuthorization(r.Receipt)
	if e != nil {
		return e
	}
	if !ed25519.Verify(key[:], h[:], r.Signature[:]) {
		return core.ErrIdentitySignatureInvalid
	}
	return ctx.Err()
}
