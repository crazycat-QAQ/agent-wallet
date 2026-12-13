package identity

import (
	"context"
	"crypto/ed25519"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type AuditSignatures struct{ codec protocol.AuditCodec }

func NewAuditSignatures(c protocol.AuditCodec) (*AuditSignatures, error) {
	if c == nil {
		return nil, core.ErrInvalidArgument
	}
	return &AuditSignatures{c}, nil
}
func (s *AuditSignatures) SignAudit(ctx context.Context, seed secretmodel.SecretBytes, e audit.Event) (out audit.SignedEvent, err error) {
	defer func() {
		if err != nil {
			out = audit.SignedEvent{}
		}
	}()
	if s == nil || s.codec == nil || ctx == nil || e.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	h, err := s.codec.HashAudit(e)
	if err != nil {
		return out, err
	}
	err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, public identity.IdentityPublicKey) error {
		if keyID(public) != e.KeyID {
			return core.ErrIdentityKeyMismatch
		}
		sig := ed25519.Sign(private, h[:])
		defer clear(sig)
		if !ed25519.Verify(public[:], h[:], sig) {
			return core.ErrIdentityOperationFailed
		}
		out = audit.SignedEvent{Event: e, Signature: identity.MessageSignature(sig)}
		return nil
	})
	return
}
func (s *AuditSignatures) VerifyAudit(ctx context.Context, key identity.IdentityPublicKey, e audit.SignedEvent) error {
	if s == nil || s.codec == nil || ctx == nil || e.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if x := ctx.Err(); x != nil {
		return x
	}
	if validatePublicKey(key) != nil || keyID(key) != e.Event.KeyID {
		return core.ErrIdentityKeyMismatch
	}
	h, x := s.codec.HashAudit(e.Event)
	if x != nil {
		return x
	}
	if !ed25519.Verify(key[:], h[:], e.Signature[:]) {
		return core.ErrIdentitySignatureInvalid
	}
	return ctx.Err()
}
