package identity

import (
	"context"
	"crypto/ed25519"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type CriticalSignatures struct{ codec protocol.CriticalCodec }

func NewCriticalSignatures(c protocol.CriticalCodec) (*CriticalSignatures, error) {
	if c == nil {
		return nil, core.ErrInvalidArgument
	}
	return &CriticalSignatures{c}, nil
}
func (s *CriticalSignatures) SignCritical(ctx context.Context, seed secretmodel.SecretBytes, r journal.Record) (out journal.SignedRecord, err error) {
	defer func() {
		if err != nil {
			out = journal.SignedRecord{}
		}
	}()
	if s == nil || s.codec == nil || ctx == nil || r.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	h, err := s.codec.HashCritical(r)
	if err != nil {
		return out, err
	}
	err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, public identity.IdentityPublicKey) error {
		if keyID(public) != r.KeyID {
			return core.ErrIdentityKeyMismatch
		}
		sig := ed25519.Sign(private, h[:])
		defer clear(sig)
		if !ed25519.Verify(public[:], h[:], sig) {
			return core.ErrIdentityOperationFailed
		}
		out = journal.SignedRecord{Record: r, Signature: identity.MessageSignature(sig)}
		return nil
	})
	return
}
func (s *CriticalSignatures) VerifyCritical(ctx context.Context, key identity.IdentityPublicKey, r journal.SignedRecord) error {
	if s == nil || s.codec == nil || ctx == nil || r.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if validatePublicKey(key) != nil || keyID(key) != r.Record.KeyID {
		return core.ErrIdentityKeyMismatch
	}
	h, e := s.codec.HashCritical(r.Record)
	if e != nil {
		return e
	}
	if !ed25519.Verify(key[:], h[:], r.Signature[:]) {
		return core.ErrIdentitySignatureInvalid
	}
	return ctx.Err()
}
