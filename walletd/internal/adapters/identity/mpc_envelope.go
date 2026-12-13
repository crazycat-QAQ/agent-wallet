package identity

import (
	"context"
	"crypto/ed25519"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"reflect"
)

type MPCEnvelopeSignatures struct{ codec protocol.MPCEnvelopeCodec }

var _ protocol.MPCEnvelopeSignatures = (*MPCEnvelopeSignatures)(nil)

func NewMPCEnvelopeSignatures(c protocol.MPCEnvelopeCodec) (*MPCEnvelopeSignatures, error) {
	if c == nil || reflect.ValueOf(c).Kind() == reflect.Pointer && reflect.ValueOf(c).IsNil() {
		return nil, core.ErrInvalidArgument
	}
	return &MPCEnvelopeSignatures{c}, nil
}
func (s *MPCEnvelopeSignatures) SignMPCEnvelope(ctx context.Context, seed secretmodel.SecretBytes, h mpcsession.Header, payload []byte) (out mpcsession.Envelope, err error) {
	defer func() {
		if err != nil {
			out.Destroy()
			out = mpcsession.Envelope{}
		}
	}()
	if s == nil || s.codec == nil || ctx == nil || h.Validate() != nil || uint64(len(payload)) != h.PayloadBytes || len(payload) > mpcsession.MaxPayloadBytes {
		return out, core.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	owned := append([]byte{}, payload...)
	defer clear(owned)
	ph, err := s.codec.HashMPCPayload(owned)
	if err != nil || ph != h.PayloadHash {
		return out, core.ErrScopeMismatch
	}
	digest, err := s.codec.HashMPCHeader(h)
	digest, err = checkedDigest(ctx, digest, err)
	if err != nil {
		return out, err
	}
	err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, public identity.IdentityPublicKey) error {
		if keyID(public) != h.Sender.KeyID {
			return core.ErrIdentityKeyMismatch
		}
		sig := ed25519.Sign(private, digest[:])
		defer clear(sig)
		if !ed25519.Verify(public[:], digest[:], sig) {
			return core.ErrIdentityOperationFailed
		}
		out, err = mpcsession.NewEnvelope(h, owned, identity.MessageSignature(sig))
		return err
	})
	return out, err
}
func (s *MPCEnvelopeSignatures) VerifyMPCEnvelope(ctx context.Context, key identity.IdentityPublicKey, e mpcsession.Envelope) error {
	if s == nil || s.codec == nil || ctx == nil || e.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if validatePublicKey(key) != nil || keyID(key) != e.Header.Sender.KeyID {
		return core.ErrIdentityKeyMismatch
	}
	payload := e.PayloadBytes()
	defer clear(payload)
	ph, err := s.codec.HashMPCPayload(payload)
	if err != nil || ph != e.Header.PayloadHash {
		return core.ErrScopeMismatch
	}
	digest, err := s.codec.HashMPCHeader(e.Header)
	digest, err = checkedDigest(ctx, digest, err)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key[:], digest[:], e.Signature[:]) {
		return core.ErrIdentitySignatureInvalid
	}
	return ctx.Err()
}
