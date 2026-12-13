package protocol

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Typed codecs do not establish current binding, freshness or authorization.
type MPCEnvelopeCodec interface {
	EncodeMPCHeader(mpcsession.Header) ([]byte, error)
	DecodeMPCHeader([]byte) (mpcsession.Header, error)
	HashMPCHeader(mpcsession.Header) (identity.MessageDigest, error)
	HashMPCPayload([]byte) (identity.MessageDigest, error)
	EncodeMPCEnvelope(mpcsession.Envelope) ([]byte, error)
	DecodeMPCEnvelope([]byte) (mpcsession.Envelope, error)
}

// Internal crypto only; seed is borrowed synchronously, never retained. This
// is not a Runtime capability, caller authentication or arbitrary hash signer.
type MPCEnvelopeSignatures interface {
	SignMPCEnvelope(context.Context, secret.SecretBytes, mpcsession.Header, []byte) (mpcsession.Envelope, error)
	VerifyMPCEnvelope(context.Context, identity.IdentityPublicKey, mpcsession.Envelope) error
}
