package storage

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
)

// UnitOfWork runs fn once against a single atomic transaction. It must not retry
// fn automatically: callers may coordinate operations with external effects.
// Reads use a consistent committed snapshot plus this transaction's own writes;
// another transaction's uncommitted or partially committed writes are invisible.
//
// Nil means COMMIT is known to have succeeded. A callback error or panic rolls
// back all writes (a panic is rethrown after cleanup). Cancellation before commit
// rolls back. If commit was attempted but its outcome is unknown, the adapter
// must return domain.ErrCommitUnknown rather than claim rollback; callers reconcile by
// the same operation/idempotency ID in a fresh transaction, never blindly repeat.
//
// Repository success within fn is provisional. Signing and external publication
// cannot depend on it before WithinTransaction succeeds. Future Audit, Outbox and
// Critical Journal ports must join this transaction, not commit independently.
type UnitOfWork interface {
	WithinTransaction(ctx context.Context, fn func(tx TxPorts) error) error
}

// TxPorts exposes only repositories bound to the callback's transaction and
// context. They cannot open independent transactions or outlive the callback;
// use after closure returns domain.ErrTransactionClosed. Nested calls carrying
// Context() return domain.ErrNestedTransaction; overlapping use returns
// domain.ErrTransactionInUse. Do not mix repositories and another transaction's
// Context. SQLite also rejects overlapping top-level business transactions on
// one Store rather than queueing an unscoped reentrant call behind itself.
// All repositories must be present. No SQL connection or vendor handle is exposed.
type TxPorts interface {
	// Context carries transaction cancellation and scope identity. Pass it to
	// transaction work and nested use cases instead of dropping back to Background.
	Context() context.Context
	AuthorityStateRecoveryGuard() AuthorityStateRecoveryGuard
	Instances() InstanceRepository
	Wallets() WalletRepository
	Operations() OperationRepository
	Idempotency() IdempotencyRepository
	InstanceKeys() InstanceKeyEnvelopeStore
	WalletKeys() WalletKeyEnvelopeStore
	Secrets() SecretBlobStore
	PasswordChanges() PasswordChangeRepository
	InstanceIdentity() InstanceIdentityRepository
	Identity() IdentityRepository
	Replay() ReplayRepository
	Rotations() CredentialRotationRepository
	LocalHD() LocalHDRepository
	Addresses() AddressRepository
	Policies() PolicyRepository
	Nonces() NonceRepository
	Transactions() TransactionRepository
	Audits() AuditRepository
	Work() WorkRepository
	Outbox() OutboxRepository
	Journal() CriticalJournal
	Quota() QuotaRepository
	Observations() ObservationRepository
	Replacements() ReplacementRepository
	Reconciliation() ReconciliationRepository
	Management() ManagementRepository
	OwnerTasks() OwnerTaskStore
	Pairings() PairingRepository
	Peering() PeeringRepository
	MPCSessions() MPCSessionStore
	MPCConfigs() MPCConfigStore
	Recovery() RecoveryRepository
	Refresh() RefreshRepository
	DeviceRecovery() DeviceRecoveryRepository
}

// AuthorityStateRecoveryGuard checks the local signer under the caller’s transaction.
type AuthorityStateRecoveryGuard interface {
	VerifyWallet(context.Context, domaincore.WalletRef, domaincore.NodeRole, recovery.TrustedJournalHead) error
	CheckSigning(context.Context, domaincore.NodeRole) error
}

// InstanceRepository addresses the single instance owned by this store. It
// rejects IDs for other instances. NodeRole and Environment are immutable.
type InstanceRepository interface {
	Create(ctx context.Context, instance storagemodel.InstanceMetadata) error
	Get(ctx context.Context, id domaincore.InstanceID) (storagemodel.InstanceMetadata, error)
	CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.InstanceMetadata) error
}

// WalletRepository holds public wallet metadata. It is separate from the secret
// blob and key-envelope stores. Wallet mode is immutable.
type WalletRepository interface {
	Create(ctx context.Context, wallet storagemodel.WalletMetadata) error
	Get(ctx context.Context, ref domaincore.WalletRef) (storagemodel.WalletMetadata, error)
	List(ctx context.Context, query storagemodel.WalletQuery) ([]storagemodel.WalletMetadata, error)
	CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.WalletMetadata) error
}

// OperationRepository supports recovery by the original operation ID, including
// after an uncertain commit. Kind is immutable; terminal results cannot change.
type OperationRepository interface {
	Create(ctx context.Context, operation storagemodel.OperationRecord) error
	Get(ctx context.Context, ref domaincore.OperationRef) (storagemodel.OperationRecord, error)
	List(ctx context.Context, query storagemodel.OperationQuery) ([]storagemodel.OperationRecord, error)
	CompareAndSet(ctx context.Context, expected domaincore.StateVersion, next storagemodel.OperationRecord) error
}

// IdempotencyRepository stores an immutable key/hash to operation association.
type IdempotencyRepository interface {
	Get(ctx context.Context, ref storagemodel.IdempotencyRef) (storagemodel.IdempotencyRecord, error)

	// CreateOrGet atomically inserts candidate if its scoped key is absent. An
	// existing key with the same BodyHash returns the original record, including
	// its original OperationID. A different hash returns domain.ErrIdempotencyConflict
	// without overwriting or returning the old successful result.
	//
	// The returned operation association and any newly created OperationRecord
	// must commit together in this UnitOfWork. The operation must exist in the
	// same scope and have the same kind at commit (ValidateOperation). Use
	// ValidateReplay for existing candidates. A retry must follow the returned
	// OperationID instead of creating another operation for the same key.
	CreateOrGet(ctx context.Context, candidate storagemodel.IdempotencyRecord) (storagemodel.IdempotencyRecord, error)
}
