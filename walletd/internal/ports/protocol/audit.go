package protocol

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type AuditCodec interface {
	EncodeAudit(audit.Event) ([]byte, error)
	DecodeAudit([]byte) (audit.Event, error)
	HashAudit(audit.Event) (audit.Hash, error)
	EncodeSignedAudit(audit.SignedEvent) ([]byte, error)
	DecodeSignedAudit([]byte) (audit.SignedEvent, error)
	HashSignedAudit(audit.SignedEvent) (audit.Hash, error)
}

// Internal typed signing only; seeds remain confined to Keyruntime/crypto.
type AuditSignatures interface {
	SignAudit(context.Context, secret.SecretBytes, audit.Event) (audit.SignedEvent, error)
	VerifyAudit(context.Context, identity.IdentityPublicKey, audit.SignedEvent) error
}
