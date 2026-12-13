package core

import (
	"fmt"
)

// ErrorCode is a stable, comparable error category. It supports errors.Is when
// returned directly or wrapped; it never contains a driver error or user input.
// API error messages and retry instructions are mapped by the application later.
type ErrorCode string

const ErrNodeStopping ErrorCode = "NODE_STOPPING"
const ErrPolicySyncPending ErrorCode = "POLICY_SYNC_PENDING"
const ErrBindingConflict ErrorCode = "BINDING_CONFLICT"
const ErrResourceLimited ErrorCode = "RESOURCE_LIMITED"
const ErrInvalidArgument ErrorCode = "INVALID_ARGUMENT"

const ErrInvalidMessageEncoding ErrorCode = "INVALID_MESSAGE_ENCODING"

const ErrCanonicalCodecUnavailable ErrorCode = "CANONICAL_CODEC_UNAVAILABLE"

const ErrNotFound ErrorCode = "NOT_FOUND"

const ErrAlreadyExists ErrorCode = "ALREADY_EXISTS"

const ErrVersionConflict ErrorCode = "VERSION_CONFLICT"

const ErrInvalidTransition ErrorCode = "INVALID_TRANSITION"

const ErrImmutableField ErrorCode = "IMMUTABLE_FIELD"

const ErrScopeMismatch ErrorCode = "SCOPE_MISMATCH"

const ErrIdempotencyConflict ErrorCode = "IDEMPOTENCY_CONFLICT"

const ErrCommitUnknown ErrorCode = "COMMIT_UNKNOWN"

const ErrStorageUnavailable ErrorCode = "STORAGE_UNAVAILABLE"

const ErrLocalStateRecoveryBlocked ErrorCode = "LOCAL_STATE_RECOVERY_BLOCKED"
const ErrPolicyStateRecoveryBlocked ErrorCode = "POLICY_STATE_RECOVERY_BLOCKED"

const ErrStorageFailure ErrorCode = "STORAGE_FAILURE"

const ErrTransactionClosed ErrorCode = "TRANSACTION_CLOSED"

const ErrTransactionInUse ErrorCode = "TRANSACTION_IN_USE"

const ErrNestedTransaction ErrorCode = "NESTED_TRANSACTION"

const ErrUnsafeDataDirectory ErrorCode = "UNSAFE_DATA_DIRECTORY"

const ErrDataDirectoryInUse ErrorCode = "DATA_DIRECTORY_IN_USE"

const ErrDataDirectoryClosed ErrorCode = "DATA_DIRECTORY_CLOSED"

const ErrIsolationRequired ErrorCode = "ISOLATION_REQUIRED"

const ErrUnsupportedFilesystem ErrorCode = "UNSUPPORTED_FILESYSTEM"

const ErrStorageConfiguration ErrorCode = "STORAGE_CONFIGURATION"

const ErrStorageClosed ErrorCode = "STORAGE_CLOSED"

const ErrMigrationSource ErrorCode = "MIGRATION_SOURCE_INVALID"

const ErrMigrationHistory ErrorCode = "MIGRATION_HISTORY_INVALID"

const ErrMigrationChecksum ErrorCode = "MIGRATION_CHECKSUM_MISMATCH"

const ErrMigrationRequired ErrorCode = "MIGRATION_REQUIRED"
const ErrSchemaTooNew ErrorCode = "SCHEMA_TOO_NEW"

const ErrMigrationFailed ErrorCode = "MIGRATION_FAILED"

func (c ErrorCode) Valid() bool {
	switch c {
	case ErrBindingConflict, ErrPolicySyncPending, ErrNodeStopping, ErrResourceLimited, ErrLocalStateRecoveryBlocked, ErrPolicyStateRecoveryBlocked, ErrInvalidArgument, ErrInvalidMessageEncoding, ErrCanonicalCodecUnavailable,
		ErrAuthenticationFailed, ErrAuthenticationUnavailable, ErrAuthenticationExpired, ErrPrincipalEncoding,
		ErrReplayDetected, ErrReplayUnavailable,
		ErrAuthorizationDenied, ErrAuthorizationUnavailable,
		ErrIdentityUnavailable, ErrInvalidIdentityPublicKey, ErrIdentityKeyUnavailable,
		ErrIdentityKeyMismatch, ErrIdentitySignatureInvalid, ErrIdentityOperationFailed,
		ErrNotFound, ErrAlreadyExists, ErrVersionConflict,
		ErrInvalidTransition, ErrImmutableField, ErrScopeMismatch,
		ErrIdempotencyConflict, ErrCommitUnknown, ErrStorageUnavailable,
		ErrStorageFailure, ErrTransactionClosed, ErrTransactionInUse, ErrNestedTransaction,
		ErrUnsafeDataDirectory, ErrDataDirectoryInUse, ErrDataDirectoryClosed,
		ErrIsolationRequired, ErrUnsupportedFilesystem, ErrStorageConfiguration, ErrStorageClosed,
		ErrMigrationSource, ErrMigrationHistory, ErrMigrationChecksum, ErrMigrationRequired, ErrSchemaTooNew, ErrMigrationFailed:
		return true
	default:
		return false
	}
}

func (c ErrorCode) Error() string {
	if !c.Valid() {
		return "UNKNOWN_ERROR"
	}
	return string(c)
}

const ErrAuthenticationFailed ErrorCode = "AUTHENTICATION_FAILED"

const ErrAuthenticationUnavailable ErrorCode = "AUTHENTICATION_UNAVAILABLE"

const ErrAuthenticationExpired ErrorCode = "AUTHENTICATION_EXPIRED"

const ErrPrincipalEncoding ErrorCode = "PRINCIPAL_ENCODING_FORBIDDEN"

const ErrIdentityUnavailable ErrorCode = "IDENTITY_UNAVAILABLE"

const ErrInvalidIdentityPublicKey ErrorCode = "INVALID_IDENTITY_PUBLIC_KEY"

const ErrIdentityKeyUnavailable ErrorCode = "IDENTITY_KEY_UNAVAILABLE"

const ErrIdentityKeyMismatch ErrorCode = "IDENTITY_KEY_MISMATCH"

const ErrIdentitySignatureInvalid ErrorCode = "IDENTITY_SIGNATURE_INVALID"

const ErrIdentityOperationFailed ErrorCode = "IDENTITY_OPERATION_FAILED"

const ErrAuthorizationDenied ErrorCode = "AUTHORIZATION_DENIED"

const ErrAuthorizationUnavailable ErrorCode = "AUTHORIZATION_UNAVAILABLE"

// SecretErrorCode is separate from persisted Operation ErrorCode. Extending
// crypto failures does not silently change the SQL error-code enum.
type SecretErrorCode string

const ErrKeyRuntimeClosed SecretErrorCode = "KEY_RUNTIME_CLOSED"

const ErrUnlockLimit SecretErrorCode = "UNLOCK_LIMIT"

const ErrMnemonicGeneration SecretErrorCode = "MNEMONIC_GENERATION_FAILED"

const ErrMnemonicCodec SecretErrorCode = "MNEMONIC_CODEC_FAILED"

const ErrInvalidMnemonic SecretErrorCode = "INVALID_MNEMONIC"

const ErrInvalidBIP39Passphrase SecretErrorCode = "INVALID_BIP39_PASSPHRASE"

const ErrPasswordChangeUncertain SecretErrorCode = "PASSWORD_CHANGE_UNCERTAIN"

const ErrPolicyActivationUncertain SecretErrorCode = "POLICY_ACTIVATION_UNCERTAIN"

const ErrWalletCreationUncertain SecretErrorCode = "WALLET_CREATION_UNCERTAIN"

const ErrDuplicateRootKey SecretErrorCode = "DUPLICATE_ROOT_KEY"

const ErrSigningUnavailable SecretErrorCode = "SIGNING_UNAVAILABLE"

const ErrSigningInputMismatch SecretErrorCode = "SIGNING_INPUT_MISMATCH"

const ErrSigningUncertain SecretErrorCode = "SIGNING_UNCERTAIN"

const ErrSignatureInvalid SecretErrorCode = "SIGNATURE_INVALID"

const ErrRecoveryPackageInvalid SecretErrorCode = "RECOVERY_PACKAGE_INVALID"

const ErrSecretDestroyed SecretErrorCode = "SECRET_DESTROYED"

const ErrSecretInUse SecretErrorCode = "SECRET_IN_USE"

const ErrSecretEncoding SecretErrorCode = "SECRET_ENCODING_FORBIDDEN"

const ErrInvalidEnvelope SecretErrorCode = "INVALID_ENVELOPE"

const ErrUnsupportedEnvelope SecretErrorCode = "UNSUPPORTED_ENVELOPE"

const ErrSecretAuthentication SecretErrorCode = "SECRET_AUTHENTICATION_FAILED"

const ErrEntropyFailure SecretErrorCode = "ENTROPY_FAILURE"

const ErrKeyDerivation SecretErrorCode = "KEY_DERIVATION_FAILED"

const ErrSecretCipher SecretErrorCode = "SECRET_CIPHER_FAILED"

const ErrProtectorBusy SecretErrorCode = "PROTECTOR_BUSY"

const ErrInstanceSealed SecretErrorCode = "INSTANCE_SEALED"

const ErrWalletLocked SecretErrorCode = "WALLET_LOCKED"

const ErrInvalidLease SecretErrorCode = "INVALID_LEASE"

func (e SecretErrorCode) Valid() bool {
	if e == ErrWalletCreationUncertain || e == ErrDuplicateRootKey || e == ErrSigningUnavailable || e == ErrSigningInputMismatch || e == ErrSigningUncertain || e == ErrSignatureInvalid || e == ErrRecoveryPackageInvalid {
		return true
	}
	switch e {
	case ErrPolicyActivationUncertain, ErrCredentialRotationUncertain, ErrPasswordChangeUncertain, ErrKeyRuntimeClosed, ErrUnlockLimit, ErrMnemonicGeneration, ErrMnemonicCodec, ErrInvalidMnemonic, ErrInvalidBIP39Passphrase, ErrSecretDestroyed, ErrSecretInUse, ErrSecretEncoding, ErrInvalidEnvelope, ErrUnsupportedEnvelope, ErrSecretAuthentication, ErrEntropyFailure, ErrKeyDerivation, ErrSecretCipher, ErrProtectorBusy, ErrInstanceSealed, ErrWalletLocked, ErrInvalidLease:
		return true
	}
	return false
}

func (e SecretErrorCode) Error() string {
	if e.Valid() {
		return string(e)
	}
	return "UNKNOWN_SECRET_ERROR"
}

func (e SecretErrorCode) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(e.Error())) }

const ErrCredentialRotationUncertain SecretErrorCode = "CREDENTIAL_ROTATION_UNCERTAIN"

const ErrReplayDetected ErrorCode = "REPLAY_DETECTED"

const ErrReplayUnavailable ErrorCode = "REPLAY_UNAVAILABLE"
