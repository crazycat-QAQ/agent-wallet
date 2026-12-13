package protocol

import (
	"context"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type CriticalCodec interface {
	EncodeCritical(journal.Record) ([]byte, error)
	DecodeCritical([]byte) (journal.Record, error)
	HashCritical(journal.Record) (journal.Hash, error)
	EncodeSignedCritical(journal.SignedRecord) ([]byte, error)
	DecodeSignedCritical([]byte) (journal.SignedRecord, error)
	HashSignedCritical(journal.SignedRecord) (journal.Hash, error)
}
type CriticalSignatures interface {
	SignCritical(context.Context, secret.SecretBytes, journal.Record) (journal.SignedRecord, error)
	VerifyCritical(context.Context, identity.IdentityPublicKey, journal.SignedRecord) error
}
