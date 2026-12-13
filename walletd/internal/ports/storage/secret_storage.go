package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Secret stores accept only ciphertext and public metadata. They never encrypt,
// decrypt, or accept SecretBytes/DataKeyHandle. Shape checks do not authenticate
// ciphertext; KeyService/EnvelopeCipher must verify full context on use.
//
// Put with nil expected creates an absent record at version 1; an existing live
// record returns ErrAlreadyExists. Non-nil expected must be in [1, MaxVersion-1]
// and atomically replaces that version with expected+1. Missing records return
// ErrNotFound; stale versions return ErrVersionConflict. No unconditional upsert.
// CAS versions are independent of DataKeyVersion and EnvelopeVersion.
//
// All keys are fully scoped; no empty-ID wildcard. Return values are detached,
// and every error returns a zero envelope/version. Callers must not concurrently
// mutate input buffers. SQLite provides these ports through TxPorts with the
// same cancellation, rollback and lifetime contract as business repositories.
// Remote adapters must preserve CAS, but cannot join a local SQL transaction;
// split-store workflows require explicit consistency orchestration.
type InstanceKeyEnvelopeStore interface {
	Put(context.Context, domaincore.InstanceID, *domaincore.StateVersion, secretmodel.InstanceKeyEnvelope) (domaincore.StateVersion, error)
	Get(context.Context, domaincore.InstanceID) (secretmodel.InstanceKeyEnvelope, domaincore.StateVersion, error)
}

type WalletKeyEnvelopeStore interface {
	Put(context.Context, domaincore.WalletRef, *domaincore.StateVersion, secretmodel.WalletKeyEnvelope) (domaincore.StateVersion, error)
	Get(context.Context, domaincore.WalletRef) (secretmodel.WalletKeyEnvelope, domaincore.StateVersion, error)
}

type SecretBlobStore interface {
	Put(context.Context, secretmodel.SecretKey, *domaincore.StateVersion, secretmodel.EncryptedSecretEnvelope) (domaincore.StateVersion, error)
	Get(context.Context, secretmodel.SecretKey) (secretmodel.EncryptedSecretEnvelope, domaincore.StateVersion, error)
	// Delete requires an exact live version, increments it, and leaves a payload-
	// free tombstone. Get then returns ErrNotFound. A nil-expected Put can recreate
	// the key at tombstoneVersion+1, never reset it to 1 (avoiding stale-writer ABA).
	// Repeated Delete returns ErrNotFound. Versions never wrap. Logical deletion
	// is not secure erasure of old pages, WAL, snapshots or backups.
	Delete(context.Context, secretmodel.SecretKey, domaincore.StateVersion) error
}
