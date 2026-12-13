-- Initial schema for a new Local or Policy node. Each node owns a separate database.

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version BETWEEN 1 AND 9999),
    name TEXT NOT NULL UNIQUE,
    checksum BLOB NOT NULL CHECK (length(checksum) = 32),
    applied_at TEXT NOT NULL
) STRICT;

CREATE TABLE instance_metadata (
    instance_id TEXT NOT NULL CHECK (length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128
        AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(instance_id, char(0)) = 0),
    singleton INTEGER NOT NULL DEFAULT 1 UNIQUE CHECK (singleton = 1),
    node_role TEXT NOT NULL CHECK (node_role IN ('local', 'policy')),
    environment TEXT NOT NULL CHECK (length(CAST(environment AS BLOB)) BETWEEN 1 AND 64
        AND environment GLOB '[A-Za-z0-9]*' AND environment NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(environment, char(0)) = 0),
    owner_public_key_version INTEGER NOT NULL CHECK (owner_public_key_version BETWEEN 0 AND 9223372036854775807),
    state TEXT NOT NULL CHECK (state IN ('UNINITIALIZED', 'INITIALIZED')),
    state_version INTEGER NOT NULL DEFAULT 1 CHECK (state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB)) = 30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(created_at, 1, 19), '+0 days') IS substr(created_at, 1, 19)),
    updated_at TEXT NOT NULL CHECK (length(CAST(updated_at AS BLOB)) = 30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(updated_at, 1, 19), '+0 days') IS substr(updated_at, 1, 19)),
    PRIMARY KEY (instance_id),
    CHECK (state != 'INITIALIZED' OR owner_public_key_version > 0),
    CHECK (updated_at >= created_at)
) STRICT;

CREATE TABLE wallet_metadata (
    instance_id TEXT NOT NULL CHECK (length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128
        AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(instance_id, char(0)) = 0),
    wallet_id TEXT NOT NULL CHECK (length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128
        AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(wallet_id, char(0)) = 0),
    mode TEXT NOT NULL CHECK (mode IN ('local_hd', 'mpc_2of2')),
    state TEXT NOT NULL CHECK (state IN ('CREATE_PENDING', 'MATERIAL_STAGED', 'BACKUP_READY', 'COMMITTING', 'ACTIVE', 'LOCKED', 'ABORTING', 'ABORTED', 'COMMIT_UNKNOWN', 'CREATE_RECOVERY_REQUIRED', 'RECOVERY_LOCKED', 'REFRESH_COMMITTING', 'ARCHIVED')),
    state_version INTEGER NOT NULL DEFAULT 1 CHECK (state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB)) = 30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(created_at, 1, 19), '+0 days') IS substr(created_at, 1, 19)),
    updated_at TEXT NOT NULL CHECK (length(CAST(updated_at AS BLOB)) = 30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(updated_at, 1, 19), '+0 days') IS substr(updated_at, 1, 19)),
    PRIMARY KEY (instance_id, wallet_id),
    CHECK (mode != 'local_hd' OR state != 'REFRESH_COMMITTING'),
    CHECK (updated_at >= created_at),
    FOREIGN KEY (instance_id) REFERENCES instance_metadata(instance_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE operation_records (
    instance_id TEXT NOT NULL CHECK (length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128
        AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(instance_id, char(0)) = 0),
    operation_id TEXT NOT NULL CHECK (length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128
        AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(operation_id, char(0)) = 0),
    wallet_id TEXT NOT NULL DEFAULT '' CHECK (wallet_id = ''),
    kind TEXT NOT NULL CHECK (kind IN ('INSTANCE_INIT', 'WALLET_CREATE')),
    state TEXT NOT NULL CHECK (state IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED')),
    result BLOB NOT NULL DEFAULT X'' CHECK (length(result) <= 65536),
    error_code TEXT NOT NULL DEFAULT '' CHECK (error_code IN (
        '', 'INVALID_ARGUMENT',
        'NOT_FOUND',
        'ALREADY_EXISTS',
        'VERSION_CONFLICT',
        'INVALID_TRANSITION',
        'IMMUTABLE_FIELD',
        'SCOPE_MISMATCH',
        'IDEMPOTENCY_CONFLICT',
        'COMMIT_UNKNOWN',
        'STORAGE_UNAVAILABLE',
        'STORAGE_FAILURE',
        'TRANSACTION_CLOSED',
        'TRANSACTION_IN_USE',
        'NESTED_TRANSACTION',
        'UNSAFE_DATA_DIRECTORY',
        'DATA_DIRECTORY_IN_USE',
        'DATA_DIRECTORY_CLOSED',
        'ISOLATION_REQUIRED',
        'UNSUPPORTED_FILESYSTEM',
        'STORAGE_CONFIGURATION',
        'STORAGE_CLOSED',
        'MIGRATION_SOURCE_INVALID',
        'MIGRATION_HISTORY_INVALID',
        'MIGRATION_CHECKSUM_MISMATCH',
        'SCHEMA_TOO_NEW',
        'MIGRATION_FAILED')),
    state_version INTEGER NOT NULL DEFAULT 1 CHECK (state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB)) = 30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(created_at, 1, 19), '+0 days') IS substr(created_at, 1, 19)),
    updated_at TEXT NOT NULL CHECK (length(CAST(updated_at AS BLOB)) = 30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(updated_at, 1, 19), '+0 days') IS substr(updated_at, 1, 19)),
    PRIMARY KEY (instance_id, operation_id),
    UNIQUE (instance_id, wallet_id, kind, operation_id),
    CHECK ((state IN ('PENDING', 'RUNNING') AND length(result) = 0 AND error_code = '')
        OR (state = 'SUCCEEDED' AND length(result) > 0 AND error_code = '')
        OR (state = 'FAILED' AND length(result) = 0 AND error_code != '' AND error_code != 'COMMIT_UNKNOWN')
        OR (state = 'RECOVERY_REQUIRED' AND length(result) = 0 AND error_code != '')),
    CHECK (updated_at >= created_at),
    FOREIGN KEY (instance_id) REFERENCES instance_metadata(instance_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE idempotency_records (
    instance_id TEXT NOT NULL CHECK (length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128
        AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(instance_id, char(0)) = 0),
    wallet_id TEXT NOT NULL DEFAULT '' CHECK (wallet_id = ''),
    caller_id TEXT NOT NULL CHECK (length(CAST(caller_id AS BLOB)) BETWEEN 1 AND 128
        AND caller_id GLOB '[A-Za-z0-9]*' AND caller_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(caller_id, char(0)) = 0),
    kind TEXT NOT NULL CHECK (kind IN ('INSTANCE_INIT', 'WALLET_CREATE')),
    idempotency_key TEXT NOT NULL CHECK (length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 256
        AND idempotency_key GLOB '[A-Za-z0-9]*' AND idempotency_key NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(idempotency_key, char(0)) = 0),
    body_hash BLOB NOT NULL CHECK (length(body_hash) = 32 AND body_hash != zeroblob(32)),
    operation_id TEXT NOT NULL CHECK (length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128
        AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(operation_id, char(0)) = 0),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB)) = 30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S', substr(created_at, 1, 19), '+0 days') IS substr(created_at, 1, 19)),
    PRIMARY KEY (instance_id, wallet_id, caller_id, kind, idempotency_key),
    FOREIGN KEY (instance_id, wallet_id, kind, operation_id)
        REFERENCES operation_records(instance_id, wallet_id, kind, operation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE instance_key_envelopes (
    instance_id TEXT NOT NULL PRIMARY KEY REFERENCES instance_metadata(instance_id),
    data_key_version INTEGER NOT NULL CHECK (data_key_version BETWEEN 1 AND 9223372036854775807),
    envelope_version INTEGER NOT NULL CHECK (envelope_version = 1),
    protector_id TEXT NOT NULL CHECK (protector_id = 'password'),
    protector_key_id TEXT NOT NULL CHECK (protector_key_id = ''),
    wrap_algorithm TEXT NOT NULL CHECK (wrap_algorithm = 'xchacha20-poly1305'),
    kdf TEXT NOT NULL CHECK (kdf = 'argon2id'),
    kdf_parameters BLOB NOT NULL CHECK (length(kdf_parameters) = 12),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) = 48),
    context_hash BLOB NOT NULL CHECK (length(context_hash) = 32 AND context_hash != zeroblob(32)),
    state_version INTEGER NOT NULL CHECK (state_version BETWEEN 1 AND 9223372036854775807)
) STRICT;

CREATE TABLE wallet_key_envelopes (
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    data_key_version INTEGER NOT NULL CHECK (data_key_version BETWEEN 1 AND 9223372036854775807),
    envelope_version INTEGER NOT NULL CHECK (envelope_version = 1),
    protector_id TEXT NOT NULL CHECK (protector_id = 'password'),
    protector_key_id TEXT NOT NULL CHECK (protector_key_id = ''),
    wrap_algorithm TEXT NOT NULL CHECK (wrap_algorithm = 'xchacha20-poly1305'),
    kdf TEXT NOT NULL CHECK (kdf = 'argon2id'),
    kdf_parameters BLOB NOT NULL CHECK (length(kdf_parameters) = 12),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) = 48),
    context_hash BLOB NOT NULL CHECK (length(context_hash) = 32 AND context_hash != zeroblob(32)),
    state_version INTEGER NOT NULL CHECK (state_version BETWEEN 1 AND 9223372036854775807),
    PRIMARY KEY (instance_id, wallet_id),
    FOREIGN KEY (instance_id, wallet_id) REFERENCES wallet_metadata(instance_id, wallet_id)
) STRICT;

CREATE TABLE encrypted_secret_blobs (
    secret_scope TEXT NOT NULL CHECK (secret_scope IN ('instance', 'wallet')),
    instance_id TEXT NOT NULL REFERENCES instance_metadata(instance_id),
    wallet_id TEXT NOT NULL,
    -- Nullable generated FK: instance secrets must not invent a wallet ID.
    wallet_owner TEXT GENERATED ALWAYS AS (NULLIF(wallet_id, '')) STORED,
    secret_type TEXT NOT NULL,
    logical_key TEXT NOT NULL CHECK (length(CAST(logical_key AS BLOB)) BETWEEN 1 AND 128
        AND logical_key GLOB '[A-Za-z0-9]*' AND logical_key NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(logical_key, char(0)) = 0),
    state_version INTEGER NOT NULL CHECK (state_version BETWEEN 1 AND 9223372036854775807),
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
    envelope_version INTEGER,
    cipher_algorithm TEXT,
    data_key_version INTEGER,
    purpose TEXT,
    nonce BLOB,
    ciphertext BLOB,
    aad_hash BLOB,
    PRIMARY KEY (secret_scope, instance_id, wallet_id, secret_type, logical_key),
    FOREIGN KEY (instance_id, wallet_owner) REFERENCES wallet_metadata(instance_id, wallet_id),
    CHECK ((secret_scope = 'instance' AND wallet_id = '' AND secret_type IN ('device-audit', 'mtls', 'instance-authentication'))
        OR (secret_scope = 'wallet' AND length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128
            AND secret_type IN ('seed', 'mnemonic', 'bip39-passphrase', 'mpc-config', 'raw-transaction'))),
    CHECK ((deleted = 1 AND envelope_version IS NULL AND cipher_algorithm IS NULL
            AND data_key_version IS NULL AND purpose IS NULL AND nonce IS NULL
            AND ciphertext IS NULL AND aad_hash IS NULL)
        OR (deleted = 0 AND envelope_version IS 1 AND cipher_algorithm IS 'xchacha20-poly1305'
            AND data_key_version IS NOT NULL AND data_key_version BETWEEN 1 AND 9223372036854775807
            AND purpose IS (CASE secret_type WHEN 'instance-authentication' THEN 'instance/authentication/v1' ELSE secret_scope || '/' || secret_type || '/v1' END)
            AND nonce IS NOT NULL AND length(nonce) = 24
            AND ciphertext IS NOT NULL AND length(ciphertext) BETWEEN 17 AND 16777232
            AND aad_hash IS NOT NULL AND length(aad_hash) = 32 AND aad_hash != zeroblob(32)))
) STRICT;

CREATE TABLE password_change_receipts (
    secret_scope TEXT NOT NULL CHECK (secret_scope IN ('instance', 'wallet')),
    instance_id TEXT NOT NULL REFERENCES instance_metadata(instance_id),
    wallet_id TEXT NOT NULL,
    wallet_owner TEXT GENERATED ALWAYS AS (NULLIF(wallet_id, '')) STORED,
    operation_id TEXT NOT NULL CHECK (length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128
        AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(operation_id,char(0))=0),
    previous_version INTEGER NOT NULL CHECK (previous_version BETWEEN 1 AND 9223372036854775806),
    credential_version INTEGER NOT NULL CHECK (credential_version=previous_version+1),
    data_key_version INTEGER NOT NULL CHECK (data_key_version BETWEEN 1 AND 9223372036854775807),
    wrapper_hash BLOB NOT NULL CHECK (length(wrapper_hash)=32 AND wrapper_hash!=zeroblob(32)),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    PRIMARY KEY (secret_scope,instance_id,wallet_id,operation_id),
    UNIQUE (secret_scope,instance_id,wallet_id,credential_version),
    FOREIGN KEY (instance_id,wallet_owner) REFERENCES wallet_metadata(instance_id,wallet_id),
    CHECK ((secret_scope='instance' AND wallet_id='') OR (secret_scope='wallet' AND length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128))
) STRICT;

CREATE TABLE instance_init_bindings (
    instance_id TEXT NOT NULL PRIMARY KEY REFERENCES instance_metadata(instance_id),
    operation_id TEXT NOT NULL,
    owner_public_key BLOB NOT NULL CHECK (length(owner_public_key)=32 AND owner_public_key!=zeroblob(32)),
    body_hash BLOB NOT NULL CHECK (length(body_hash)=32 AND body_hash!=zeroblob(32)),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    UNIQUE(instance_id,operation_id),
    FOREIGN KEY(instance_id,operation_id) REFERENCES operation_records(instance_id,operation_id)
) STRICT;

CREATE TABLE instance_initial_identities (
    instance_id TEXT NOT NULL PRIMARY KEY,
    operation_id TEXT NOT NULL,
    device_public_key BLOB NOT NULL CHECK (length(device_public_key)=32 AND device_public_key!=zeroblob(32)),
    device_key_id BLOB NOT NULL CHECK (length(device_key_id)=32 AND device_key_id!=zeroblob(32)),
    audit_public_key BLOB NOT NULL CHECK (length(audit_public_key)=32 AND audit_public_key!=zeroblob(32)),
    audit_key_id BLOB NOT NULL CHECK (length(audit_key_id)=32 AND audit_key_id!=zeroblob(32)),
    owner_command_hash BLOB NOT NULL CHECK (length(owner_command_hash)=32 AND owner_command_hash!=zeroblob(32)),
    created_at TEXT NOT NULL CHECK (length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    CHECK(device_public_key!=audit_public_key AND device_key_id!=audit_key_id),
    FOREIGN KEY(instance_id,operation_id) REFERENCES instance_init_bindings(instance_id,operation_id)
) STRICT;

CREATE TABLE owner_credentials (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
    public_key BLOB NOT NULL CHECK(length(public_key)=32 AND public_key!=zeroblob(32)),
    key_id BLOB NOT NULL CHECK(length(key_id)=32 AND key_id!=zeroblob(32)),
    status TEXT NOT NULL CHECK(status IN ('CANDIDATE','ACTIVE','SUSPENDED','REVOKED')),
    state_version INTEGER NOT NULL CHECK(state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19)),
    CHECK(updated_at>=created_at),
    PRIMARY KEY(instance_id,credential_version),
    FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id)
) STRICT;

CREATE TABLE device_credentials (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    device_id TEXT NOT NULL CHECK(length(CAST(device_id AS BLOB)) BETWEEN 1 AND 128 AND device_id GLOB '[A-Za-z0-9]*' AND device_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(device_id,char(0))=0),
    subject_instance_id TEXT NOT NULL CHECK(length(CAST(subject_instance_id AS BLOB)) BETWEEN 1 AND 128 AND subject_instance_id GLOB '[A-Za-z0-9]*' AND subject_instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(subject_instance_id,char(0))=0),
    node_role TEXT NOT NULL CHECK(node_role IN ('local','policy')),
    secret_logical_key TEXT NOT NULL DEFAULT '' CHECK(secret_logical_key='' OR (length(CAST(secret_logical_key AS BLOB)) BETWEEN 1 AND 128 AND secret_logical_key GLOB '[A-Za-z0-9]*' AND secret_logical_key NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(secret_logical_key,char(0))=0)),
    secret_version INTEGER NOT NULL CHECK(secret_version BETWEEN 0 AND 9223372036854775807),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
    public_key BLOB NOT NULL CHECK(length(public_key)=32 AND public_key!=zeroblob(32)),
    key_id BLOB NOT NULL CHECK(length(key_id)=32 AND key_id!=zeroblob(32)),
    status TEXT NOT NULL CHECK(status IN ('CANDIDATE','ACTIVE','SUSPENDED','REVOKED')),
    state_version INTEGER NOT NULL CHECK(state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19)),
    CHECK(updated_at>=created_at),
    PRIMARY KEY(instance_id,device_id,credential_version),
    FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id),
    CHECK((subject_instance_id=instance_id AND secret_logical_key!='' AND secret_version>0) OR (subject_instance_id!=instance_id AND secret_logical_key='' AND secret_version=0))
) STRICT;

CREATE TABLE agent_credentials (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0),
    agent_id TEXT NOT NULL CHECK(length(CAST(agent_id AS BLOB)) BETWEEN 1 AND 128 AND agent_id GLOB '[A-Za-z0-9]*' AND agent_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(agent_id,char(0))=0),
    binding_version INTEGER NOT NULL CHECK(binding_version BETWEEN 1 AND 9223372036854775807),
    scopes TEXT NOT NULL CHECK(length(CAST(scopes AS BLOB)) BETWEEN 2 AND 2048 AND json_valid(scopes) AND json_type(scopes)='array' AND json_array_length(scopes) BETWEEN 1 AND 16),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
    public_key BLOB NOT NULL CHECK(length(public_key)=32 AND public_key!=zeroblob(32)),
    key_id BLOB NOT NULL CHECK(length(key_id)=32 AND key_id!=zeroblob(32)),
    status TEXT NOT NULL CHECK(status IN ('CANDIDATE','ACTIVE','SUSPENDED','REVOKED')),
    state_version INTEGER NOT NULL CHECK(state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30
        AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND created_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30
        AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z'
        AND updated_at > '0001-01-01T00:00:00.000000000Z'
        AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19)),
    CHECK(updated_at>=created_at),
    PRIMARY KEY(instance_id,wallet_id,agent_id,credential_version),
    UNIQUE(instance_id,wallet_id,binding_version),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE authenticated_operation_records (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(wallet_id='' OR (length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0)),
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    kind TEXT NOT NULL CHECK(kind='AUTHENTICATED_REQUEST'),
    state TEXT NOT NULL CHECK(state IN ('PENDING','RUNNING','SUCCEEDED','FAILED','RECOVERY_REQUIRED')),
    result BLOB NOT NULL DEFAULT X'' CHECK(length(result)<=65536),
    error_code TEXT NOT NULL DEFAULT '' CHECK(error_code IN ('','ALREADY_EXISTS','AUTHENTICATION_EXPIRED','AUTHENTICATION_FAILED','AUTHENTICATION_UNAVAILABLE','CANONICAL_CODEC_UNAVAILABLE','COMMIT_UNKNOWN','DATA_DIRECTORY_CLOSED','DATA_DIRECTORY_IN_USE','ENTROPY_FAILURE','IDEMPOTENCY_CONFLICT','IDENTITY_KEY_MISMATCH','IDENTITY_KEY_UNAVAILABLE','IDENTITY_OPERATION_FAILED','IDENTITY_SIGNATURE_INVALID','IDENTITY_UNAVAILABLE','IMMUTABLE_FIELD','INSTANCE_SEALED','INVALID_ARGUMENT','INVALID_ENVELOPE','INVALID_IDENTITY_PUBLIC_KEY','INVALID_LEASE','INVALID_MESSAGE_ENCODING','INVALID_TRANSITION','ISOLATION_REQUIRED','KEY_DERIVATION_FAILED','KEY_RUNTIME_CLOSED','MIGRATION_CHECKSUM_MISMATCH','MIGRATION_FAILED','MIGRATION_HISTORY_INVALID','MIGRATION_SOURCE_INVALID','NESTED_TRANSACTION','NOT_FOUND','PASSWORD_CHANGE_UNCERTAIN','PRINCIPAL_ENCODING_FORBIDDEN','PROTECTOR_BUSY','REPLAY_DETECTED','REPLAY_UNAVAILABLE','SCHEMA_TOO_NEW','SCOPE_MISMATCH','SECRET_AUTHENTICATION_FAILED','SECRET_CIPHER_FAILED','SECRET_DESTROYED','SECRET_ENCODING_FORBIDDEN','SECRET_IN_USE','STORAGE_CLOSED','STORAGE_CONFIGURATION','STORAGE_FAILURE','STORAGE_UNAVAILABLE','TRANSACTION_CLOSED','TRANSACTION_IN_USE','UNLOCK_LIMIT','UNSAFE_DATA_DIRECTORY','UNSUPPORTED_ENVELOPE','UNSUPPORTED_FILESYSTEM','VERSION_CONFLICT','WALLET_LOCKED')),
    state_version INTEGER NOT NULL CHECK(state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30 AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND updated_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19)),
    PRIMARY KEY(instance_id,operation_id),
    UNIQUE(instance_id,wallet_id,kind,operation_id),
    CHECK((state IN ('PENDING','RUNNING') AND length(result)=0 AND error_code='') OR (state='SUCCEEDED' AND length(result)>0 AND error_code='') OR (state='FAILED' AND length(result)=0 AND error_code!='' AND error_code!='COMMIT_UNKNOWN') OR (state='RECOVERY_REQUIRED' AND length(result)=0 AND error_code!='')),
    CHECK(updated_at>=created_at),
    FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE authenticated_idempotency_records (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(wallet_id='' OR (length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0)),
    caller_id TEXT NOT NULL CHECK(length(CAST(caller_id AS BLOB)) BETWEEN 1 AND 128 AND caller_id GLOB '[A-Za-z0-9]*' AND caller_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(caller_id,char(0))=0),
    kind TEXT NOT NULL CHECK(kind='AUTHENTICATED_REQUEST'),
    idempotency_key TEXT NOT NULL CHECK(length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 256 AND idempotency_key GLOB '[A-Za-z0-9]*' AND idempotency_key NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(idempotency_key,char(0))=0),
    body_hash BLOB NOT NULL CHECK(length(body_hash)=32 AND body_hash!=zeroblob(32)),
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    PRIMARY KEY(instance_id,wallet_id,caller_id,kind,idempotency_key),
    UNIQUE(instance_id,wallet_id,caller_id,kind,idempotency_key,operation_id,body_hash),
    FOREIGN KEY(instance_id,wallet_id,kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE command_chain_heads (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
    command_sequence INTEGER NOT NULL CHECK(command_sequence BETWEEN 1 AND 9223372036854775807),
    command_hash BLOB NOT NULL CHECK(length(command_hash)=32 AND command_hash!=zeroblob(32)),
    state_version INTEGER NOT NULL CHECK(state_version BETWEEN 1 AND 9223372036854775807),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30 AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND updated_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19)),
    PRIMARY KEY(instance_id),
    CHECK(updated_at>=created_at),
    FOREIGN KEY(instance_id) REFERENCES instance_initial_identities(instance_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE replay_records (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    subject_wallet_id TEXT NOT NULL CHECK(subject_wallet_id='' OR (length(CAST(subject_wallet_id AS BLOB)) BETWEEN 1 AND 128 AND subject_wallet_id GLOB '[A-Za-z0-9]*' AND subject_wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(subject_wallet_id,char(0))=0)),
    principal_type TEXT NOT NULL CHECK(principal_type IN ('agent','owner','device')),
    principal_id TEXT NOT NULL CHECK(length(CAST(principal_id AS BLOB)) BETWEEN 1 AND 128 AND principal_id GLOB '[A-Za-z0-9]*' AND principal_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(principal_id,char(0))=0),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
    message_id TEXT NOT NULL CHECK(length(CAST(message_id AS BLOB)) BETWEEN 1 AND 128 AND message_id GLOB '[A-Za-z0-9]*' AND message_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(message_id,char(0))=0),
    session_id TEXT NOT NULL CHECK(session_id='' OR (length(CAST(session_id AS BLOB)) BETWEEN 1 AND 128 AND session_id GLOB '[A-Za-z0-9]*' AND session_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(session_id,char(0))=0)),
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9223372036854775807),
    previous_command_hash BLOB NOT NULL CHECK(length(previous_command_hash)=32),
    message_domain TEXT NOT NULL CHECK(message_domain IN ('agent-wallet/agent-request/v1','agent-wallet/owner-command/v1','agent-wallet/recovery-command/v1','agent-wallet/device-envelope/v1')),
    wallet_id TEXT NOT NULL CHECK(wallet_id='' OR (length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0)),
    caller_id TEXT NOT NULL CHECK(length(CAST(caller_id AS BLOB)) BETWEEN 1 AND 128 AND caller_id GLOB '[A-Za-z0-9]*' AND caller_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(caller_id,char(0))=0),
    kind TEXT NOT NULL CHECK(kind='AUTHENTICATED_REQUEST'),
    idempotency_key TEXT NOT NULL CHECK(length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 256 AND idempotency_key GLOB '[A-Za-z0-9]*' AND idempotency_key NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(idempotency_key,char(0))=0),
    request_id TEXT NOT NULL CHECK(length(CAST(request_id AS BLOB)) BETWEEN 1 AND 128 AND request_id GLOB '[A-Za-z0-9]*' AND request_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(request_id,char(0))=0),
    request_hash BLOB NOT NULL CHECK(length(request_hash)=32 AND request_hash!=zeroblob(32)),
    signing_hash BLOB NOT NULL CHECK(length(signing_hash)=32 AND signing_hash!=zeroblob(32)),
    proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32 AND proof_hash!=zeroblob(32)),
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    issued_at INTEGER NOT NULL CHECK(issued_at BETWEEN 1 AND 253402300799999),
    expiry INTEGER NOT NULL CHECK(expiry BETWEEN 1 AND 253402300799999 AND expiry>issued_at),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    PRIMARY KEY(instance_id,subject_wallet_id,principal_type,principal_id,credential_version,message_id),
    UNIQUE(instance_id,subject_wallet_id,principal_type,principal_id,credential_version,session_id,sequence),
    CHECK((principal_type='agent' AND subject_wallet_id!='' AND subject_wallet_id=wallet_id AND message_domain='agent-wallet/agent-request/v1') OR (principal_type='device' AND subject_wallet_id='' AND message_domain='agent-wallet/device-envelope/v1') OR (principal_type='owner' AND subject_wallet_id='' AND principal_id=instance_id AND message_domain IN ('agent-wallet/owner-command/v1','agent-wallet/recovery-command/v1'))),
    CHECK((principal_type='owner' AND session_id='' AND ((sequence=1 AND previous_command_hash=zeroblob(32)) OR (sequence>1 AND previous_command_hash!=zeroblob(32)))) OR (principal_type!='owner' AND session_id!='' AND previous_command_hash=zeroblob(32))),
    FOREIGN KEY(instance_id,wallet_id,caller_id,kind,idempotency_key,operation_id,request_hash) REFERENCES authenticated_idempotency_records(instance_id,wallet_id,caller_id,kind,idempotency_key,operation_id,body_hash) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE credential_rotation_records (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(wallet_id='' OR (length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0)),
    kind TEXT NOT NULL CHECK(kind IN ('owner','device','agent')),
    subject_id TEXT NOT NULL CHECK(length(CAST(subject_id AS BLOB)) BETWEEN 1 AND 128 AND subject_id GLOB '[A-Za-z0-9]*' AND subject_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(subject_id,char(0))=0),
    credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 2 AND 9223372036854775807),
    previous_version INTEGER NOT NULL CHECK(previous_version=credential_version-1),
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    operation_kind TEXT NOT NULL CHECK(operation_kind='AUTHENTICATED_REQUEST'),
    owner_credential_version INTEGER NOT NULL CHECK(owner_credential_version BETWEEN 1 AND 9223372036854775807),
    command_sequence INTEGER NOT NULL CHECK(command_sequence BETWEEN 2 AND 9223372036854775807),
    command_hash BLOB NOT NULL CHECK(length(command_hash)=32 AND command_hash!=zeroblob(32)),
    body_hash BLOB NOT NULL CHECK(length(body_hash)=32 AND body_hash!=zeroblob(32)),
    key_id BLOB NOT NULL CHECK(length(key_id)=32 AND key_id!=zeroblob(32)),
    record_json TEXT NOT NULL CHECK(length(CAST(record_json AS BLOB)) BETWEEN 2 AND 65536 AND json_valid(record_json) AND json_type(record_json)='object'),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    PRIMARY KEY(instance_id,operation_id),
    UNIQUE(instance_id,wallet_id,kind,subject_id,credential_version),
    CHECK((kind='agent' AND wallet_id!='') OR (kind IN ('owner','device') AND wallet_id='')),
    CHECK(kind!='owner' OR (subject_id=instance_id AND owner_credential_version=previous_version)),
    FOREIGN KEY(instance_id,wallet_id,operation_kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE local_hd_creations (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    creation_id TEXT NOT NULL CHECK(length(CAST(creation_id AS BLOB)) BETWEEN 1 AND 128 AND creation_id GLOB '[A-Za-z0-9]*' AND creation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(creation_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0),
    key_ref TEXT NOT NULL CHECK(length(CAST(key_ref AS BLOB)) BETWEEN 1 AND 128 AND key_ref GLOB '[A-Za-z0-9]*' AND key_ref NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(key_ref,char(0))=0),
    kind TEXT NOT NULL CHECK(kind IN ('generate','import')),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    PRIMARY KEY(instance_id,creation_id),
    UNIQUE(instance_id,wallet_id),
    UNIQUE(instance_id,key_ref),
    UNIQUE(instance_id,creation_id,wallet_id,key_ref),
    FOREIGN KEY(instance_id,creation_id) REFERENCES operation_records(instance_id,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE local_hd_roots (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    creation_id TEXT NOT NULL CHECK(length(CAST(creation_id AS BLOB)) BETWEEN 1 AND 128 AND creation_id GLOB '[A-Za-z0-9]*' AND creation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(creation_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0),
    key_ref TEXT NOT NULL CHECK(length(CAST(key_ref AS BLOB)) BETWEEN 1 AND 128 AND key_ref GLOB '[A-Za-z0-9]*' AND key_ref NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(key_ref,char(0))=0),
    backend_id TEXT NOT NULL CHECK(backend_id='local-hd/secp256k1/v1'),
    curve TEXT NOT NULL CHECK(curve='secp256k1'),
    public_key BLOB NOT NULL CHECK(length(public_key)=33 AND hex(substr(public_key,1,1)) IN ('02','03')),
    chain_code BLOB NOT NULL CHECK(length(chain_code)=32),
    wordlist TEXT NOT NULL CHECK(wordlist='english'),
    encoding_version INTEGER NOT NULL CHECK(encoding_version=1),
    has_passphrase INTEGER NOT NULL CHECK(has_passphrase IN (0,1)),
    data_key_version INTEGER NOT NULL CHECK(data_key_version BETWEEN 1 AND 9223372036854775807),
    PRIMARY KEY(instance_id,wallet_id),
    UNIQUE(instance_id,curve,public_key,chain_code),
    UNIQUE(instance_id,creation_id),
    FOREIGN KEY(instance_id,creation_id,wallet_id,key_ref) REFERENCES local_hd_creations(instance_id,creation_id,wallet_id,key_ref),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE local_hd_backup_verifications (
    instance_id TEXT NOT NULL CHECK(length(CAST(instance_id AS BLOB)) BETWEEN 1 AND 128 AND instance_id GLOB '[A-Za-z0-9]*' AND instance_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(instance_id,char(0))=0),
    wallet_id TEXT NOT NULL CHECK(length(CAST(wallet_id AS BLOB)) BETWEEN 1 AND 128 AND wallet_id GLOB '[A-Za-z0-9]*' AND wallet_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(wallet_id,char(0))=0),
    creation_id TEXT NOT NULL CHECK(length(CAST(creation_id AS BLOB)) BETWEEN 1 AND 128 AND creation_id GLOB '[A-Za-z0-9]*' AND creation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(creation_id,char(0))=0),
    key_ref TEXT NOT NULL CHECK(length(CAST(key_ref AS BLOB)) BETWEEN 1 AND 128 AND key_ref GLOB '[A-Za-z0-9]*' AND key_ref NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(key_ref,char(0))=0),
    verification_id TEXT NOT NULL CHECK(length(CAST(verification_id AS BLOB)) BETWEEN 1 AND 128 AND verification_id GLOB '[A-Za-z0-9]*' AND verification_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(verification_id,char(0))=0),
    package_id TEXT NOT NULL CHECK(length(CAST(package_id AS BLOB)) BETWEEN 1 AND 128 AND package_id GLOB '[A-Za-z0-9]*' AND package_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(package_id,char(0))=0),
    package_version INTEGER NOT NULL CHECK(package_version=1),
    package_created_at TEXT NOT NULL CHECK(length(CAST(package_created_at AS BLOB))=30 AND package_created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND package_created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(package_created_at,1,19),'+0 days') IS substr(package_created_at,1,19)),
    package_hash BLOB NOT NULL CHECK(length(package_hash)=32 AND package_hash!=zeroblob(32)),
    identity_hash BLOB NOT NULL CHECK(length(identity_hash)=32 AND identity_hash!=zeroblob(32)),
    source_hash BLOB NOT NULL CHECK(length(source_hash)=32 AND source_hash!=zeroblob(32)),
    data_key_version INTEGER NOT NULL CHECK(data_key_version BETWEEN 1 AND 9223372036854775807),
    source_wallet_version INTEGER NOT NULL CHECK(source_wallet_version BETWEEN 1 AND 9223372036854775806),
    ready_wallet_version INTEGER NOT NULL CHECK(ready_wallet_version=source_wallet_version+1),
    source_operation_version INTEGER NOT NULL CHECK(source_operation_version BETWEEN 1 AND 9223372036854775806),
    ready_operation_version INTEGER NOT NULL CHECK(ready_operation_version=source_operation_version+1),
    verified_at TEXT NOT NULL CHECK(length(CAST(verified_at AS BLOB))=30 AND verified_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND verified_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(verified_at,1,19),'+0 days') IS substr(verified_at,1,19)),
    PRIMARY KEY(instance_id,wallet_id),
    UNIQUE(instance_id,verification_id),
    FOREIGN KEY(instance_id,creation_id,wallet_id,key_ref) REFERENCES local_hd_creations(instance_id,creation_id,wallet_id,key_ref),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES local_hd_roots(instance_id,wallet_id)
) STRICT;

CREATE TABLE policy_manifests (
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK(policy_version BETWEEN 1 AND 9223372036854775807),
    manifest_hash BLOB NOT NULL CHECK(length(manifest_hash)=32 AND manifest_hash!=zeroblob(32)),
    previous_hash BLOB NOT NULL CHECK(length(previous_hash)=32 AND ((policy_version=1 AND previous_hash=zeroblob(32)) OR (policy_version>1 AND previous_hash!=zeroblob(32)))),
    environment TEXT NOT NULL CHECK(length(CAST(environment AS BLOB)) BETWEEN 1 AND 64 AND environment GLOB '[A-Za-z0-9]*' AND environment NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(environment,char(0))=0),
    key_ref TEXT NOT NULL CHECK(length(CAST(key_ref AS BLOB)) BETWEEN 1 AND 128 AND key_ref GLOB '[A-Za-z0-9]*' AND key_ref NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(key_ref,char(0))=0),
    root_identity_hash BLOB NOT NULL CHECK(length(root_identity_hash)=32 AND root_identity_hash!=zeroblob(32)),
    signed_manifest BLOB NOT NULL CHECK(length(signed_manifest) BETWEEN 1 AND 262144),
    activation_operation_id TEXT NOT NULL CHECK(length(CAST(activation_operation_id AS BLOB)) BETWEEN 1 AND 128 AND activation_operation_id GLOB '[A-Za-z0-9]*' AND activation_operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(activation_operation_id,char(0))=0),
    operation_kind TEXT NOT NULL CHECK(operation_kind='AUTHENTICATED_REQUEST'),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19) AND substr(created_at,20,1)='.' AND substr(created_at,21,9) NOT GLOB '*[^0-9]*' AND substr(created_at,30,1)='Z'),
    PRIMARY KEY(instance_id,wallet_id,policy_version),
    UNIQUE(instance_id,wallet_id,policy_version,manifest_hash),
    UNIQUE(instance_id,activation_operation_id),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
    FOREIGN KEY(instance_id,wallet_id,operation_kind,activation_operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE policy_heads (
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK(policy_version BETWEEN 1 AND 9223372036854775807),
    manifest_hash BLOB NOT NULL CHECK(length(manifest_hash)=32 AND manifest_hash!=zeroblob(32)),
    PRIMARY KEY(instance_id,wallet_id),
    FOREIGN KEY(instance_id,wallet_id,policy_version,manifest_hash) REFERENCES policy_manifests(instance_id,wallet_id,policy_version,manifest_hash) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE policy_activation_records (
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    operation_kind TEXT NOT NULL CHECK(operation_kind='AUTHENTICATED_REQUEST'),
    policy_version INTEGER NOT NULL CHECK(policy_version BETWEEN 1 AND 9223372036854775807),
    manifest_hash BLOB NOT NULL CHECK(length(manifest_hash)=32 AND manifest_hash!=zeroblob(32)),
    body_hash BLOB NOT NULL CHECK(length(body_hash)=32 AND body_hash!=zeroblob(32)),
    record_json TEXT NOT NULL CHECK(length(CAST(record_json AS BLOB)) BETWEEN 2 AND 524288 AND json_valid(record_json) AND json_type(record_json)='object'),
    PRIMARY KEY(instance_id,operation_id),
    FOREIGN KEY(instance_id,wallet_id,policy_version,manifest_hash) REFERENCES policy_manifests(instance_id,wallet_id,policy_version,manifest_hash) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(instance_id,wallet_id,operation_kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE evm_nonce_accounts (
 instance_id TEXT NOT NULL,
 chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),
 chain_id TEXT NOT NULL CHECK(length(chain_id) BETWEEN 1 AND 78 AND chain_id NOT GLOB '*[^0-9]*' AND substr(chain_id,1,1) BETWEEN '1' AND '9'),
 normalized_address TEXT NOT NULL CHECK(length(normalized_address)=42 AND substr(normalized_address,1,2)='0x' AND substr(normalized_address,3) NOT GLOB '*[^0-9a-f]*'),
 environment TEXT NOT NULL CHECK(length(CAST(environment AS BLOB)) BETWEEN 1 AND 64 AND environment GLOB '[A-Za-z0-9]*' AND environment NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(environment,char(0))=0),
 wallet_id TEXT NOT NULL,
 address_id TEXT NOT NULL,
 next_nonce BLOB NOT NULL CHECK(length(next_nonce)=8),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address),
 FOREIGN KEY(instance_id,wallet_id,address_id) REFERENCES wallet_addresses(instance_id,wallet_id,address_id)
) STRICT;

CREATE TABLE nonce_leases (
 instance_id TEXT NOT NULL,
 request_id TEXT NOT NULL CHECK(length(CAST(request_id AS BLOB)) BETWEEN 1 AND 128 AND request_id GLOB '[A-Za-z0-9]*' AND request_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(request_id,char(0))=0),
 wallet_id TEXT NOT NULL,
 address_id TEXT NOT NULL,
 chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),
 chain_id TEXT NOT NULL,
 normalized_address TEXT NOT NULL,
 environment TEXT NOT NULL,
 plan_version INTEGER NOT NULL CHECK(plan_version=1),
 request_hash BLOB NOT NULL CHECK(length(request_hash)=32 AND request_hash!=zeroblob(32)),
 nonce BLOB NOT NULL CHECK(length(nonce)=8 AND nonce!=x'FFFFFFFFFFFFFFFF'),
 state TEXT NOT NULL CHECK(state='ALLOCATED'),
 version INTEGER NOT NULL CHECK(version=1),
 observed_block_number BLOB NOT NULL CHECK(length(observed_block_number)=8),
 observed_block_hash BLOB NOT NULL CHECK(length(observed_block_hash)=32 AND observed_block_hash!=zeroblob(32)),
 confirmed_nonce BLOB NOT NULL CHECK(length(confirmed_nonce)=8),
 pending_nonce BLOB NOT NULL CHECK(length(pending_nonce)=8 AND pending_nonce>=confirmed_nonce),
 observed_at TEXT NOT NULL CHECK(length(CAST(observed_at AS BLOB))=30 AND observed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND observed_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(observed_at,1,19),'+0 days') IS substr(observed_at,1,19)),
 created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19) AND created_at>=observed_at),
 PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,chain_namespace,chain_id,normalized_address,nonce),
 FOREIGN KEY(instance_id,wallet_id,address_id) REFERENCES wallet_addresses(instance_id,wallet_id,address_id),
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address) REFERENCES evm_nonce_accounts(instance_id,chain_namespace,chain_id,normalized_address) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_jobs (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, wallet_id TEXT NOT NULL,
 environment TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AGENT_CONFIRMED','SIGNING_PENDING','SIGNED','SIGNATURE_UNKNOWN','RECOVERY_REQUIRED','REJECTED','CANCELLED','EXPIRED')),
 plan_state TEXT NOT NULL CHECK(plan_state IN ('PREPARED','CONFIRMED','INVALIDATED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 2 AND 9223372036854775807),
 created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
 updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30 AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND updated_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19) AND updated_at>=created_at),
 job BLOB NOT NULL CHECK(length(job) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_plans (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,environment TEXT NOT NULL,
 plan_version INTEGER NOT NULL CHECK(plan_version=1),
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 intent_hash BLOB NOT NULL CHECK(length(intent_hash)=32 AND intent_hash!=zeroblob(32)),
 agent_id TEXT NOT NULL,credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
 binding_version INTEGER NOT NULL CHECK(binding_version BETWEEN 1 AND 9223372036854775807),
 idempotency_key TEXT NOT NULL,client_request_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 initial_job BLOB NOT NULL CHECK(length(initial_job) BETWEEN 1 AND 16384),
 intent BLOB NOT NULL CHECK(length(intent) BETWEEN 1 AND 71680),
 plan BLOB NOT NULL CHECK(length(plan) BETWEEN 1 AND 98304),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 event_id TEXT NOT NULL,prepared_at TEXT NOT NULL CHECK(length(CAST(prepared_at AS BLOB))=30 AND prepared_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND prepared_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(prepared_at,1,19),'+0 days') IS substr(prepared_at,1,19)),
 kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(kind='AUTHENTICATED_REQUEST'),
 PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,wallet_id,agent_id,credential_version,idempotency_key),
 UNIQUE(instance_id,operation_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_jobs(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,request_id) REFERENCES nonce_leases(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,wallet_id,kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,event_id) REFERENCES transaction_events(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_events (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,request_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence=1),kind TEXT NOT NULL CHECK(kind='PREPARED'),
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 job_version INTEGER NOT NULL CHECK(job_version=2),created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
 PRIMARY KEY(instance_id,event_id),UNIQUE(instance_id,request_id,sequence),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE nonce_accounts_v2 (
 instance_id TEXT NOT NULL,
 chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),
 chain_id TEXT NOT NULL CHECK(length(chain_id) BETWEEN 1 AND 78 AND chain_id NOT GLOB '*[^0-9]*' AND substr(chain_id,1,1) BETWEEN '1' AND '9'),
 normalized_address TEXT NOT NULL CHECK(length(normalized_address)=42 AND substr(normalized_address,1,2)='0x' AND substr(normalized_address,3) NOT GLOB '*[^0-9a-f]*'),
 environment TEXT NOT NULL CHECK(length(CAST(environment AS BLOB)) BETWEEN 1 AND 64 AND environment GLOB '[A-Za-z0-9]*' AND environment NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(environment,char(0))=0),
 wallet_id TEXT NOT NULL,
 address_id TEXT NOT NULL,
 next_nonce BLOB NOT NULL CHECK(length(next_nonce)=8),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 allocation_count INTEGER NOT NULL CHECK(allocation_count BETWEEN 1 AND 9223372036854775807),
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address),
 FOREIGN KEY(instance_id,wallet_id,address_id) REFERENCES wallet_addresses(instance_id,wallet_id,address_id)
) STRICT;

CREATE TABLE nonce_slots (
 instance_id TEXT NOT NULL,chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),chain_id TEXT NOT NULL,normalized_address TEXT NOT NULL,
 nonce BLOB NOT NULL CHECK(length(nonce)=8 AND nonce!=x'FFFFFFFFFFFFFFFF'),
 wallet_id TEXT NOT NULL,address_id TEXT NOT NULL,request_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9223372036854775807),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807 AND version>=generation),
 state TEXT NOT NULL CHECK(state IN ('RESERVED','REUSABLE')),
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address,nonce),
 UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address) REFERENCES nonce_accounts_v2(instance_id,chain_namespace,chain_id,normalized_address) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,request_id) REFERENCES nonce_allocations(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE nonce_release_checkpoints (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9223372036854775807),
 job_version INTEGER NOT NULL CHECK(job_version BETWEEN 3 AND 9223372036854775807),
 operation_id TEXT NOT NULL,kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(kind='AUTHENTICATED_REQUEST'),
 proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32 AND proof_hash!=zeroblob(32)),
 released_at TEXT NOT NULL CHECK(length(released_at)=30),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES nonce_allocations(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,wallet_id,kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE nonce_allocations (
 instance_id TEXT NOT NULL,
 request_id TEXT NOT NULL CHECK(length(CAST(request_id AS BLOB)) BETWEEN 1 AND 128 AND request_id GLOB '[A-Za-z0-9]*' AND request_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(request_id,char(0))=0),
 wallet_id TEXT NOT NULL,
 address_id TEXT NOT NULL,
 chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),
 chain_id TEXT NOT NULL,
 normalized_address TEXT NOT NULL,
 environment TEXT NOT NULL,
 plan_version INTEGER NOT NULL CHECK(plan_version=1),
 request_hash BLOB NOT NULL CHECK(length(request_hash)=32 AND request_hash!=zeroblob(32)),
 nonce BLOB NOT NULL CHECK(length(nonce)=8 AND nonce!=x'FFFFFFFFFFFFFFFF'),
 state TEXT NOT NULL CHECK(state='ALLOCATED'),
 version INTEGER NOT NULL CHECK(version=1),
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9223372036854775807),
 observed_block_number BLOB NOT NULL CHECK(length(observed_block_number)=8),
 observed_block_hash BLOB NOT NULL CHECK(length(observed_block_hash)=32 AND observed_block_hash!=zeroblob(32)),
 confirmed_nonce BLOB NOT NULL CHECK(length(confirmed_nonce)=8),
 pending_nonce BLOB NOT NULL CHECK(length(pending_nonce)=8 AND pending_nonce>=confirmed_nonce),
 observed_at TEXT NOT NULL CHECK(length(CAST(observed_at AS BLOB))=30 AND observed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND observed_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(observed_at,1,19),'+0 days') IS substr(observed_at,1,19)),
 created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19) AND created_at>=observed_at),
 PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,chain_namespace,chain_id,normalized_address,nonce,generation),
 FOREIGN KEY(instance_id,wallet_id,address_id) REFERENCES wallet_addresses(instance_id,wallet_id,address_id),
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address) REFERENCES nonce_accounts_v2(instance_id,chain_namespace,chain_id,normalized_address) DEFERRABLE INITIALLY DEFERRED
,
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address,nonce) REFERENCES nonce_slots(instance_id,chain_namespace,chain_id,normalized_address,nonce) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_jobs_v2 (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, wallet_id TEXT NOT NULL,
 environment TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PREPARED','AGENT_CONFIRMED','SIGNING_PENDING','SIGNED','SIGNATURE_UNKNOWN','RECOVERY_REQUIRED','REJECTED','CANCELLED','EXPIRED')),
 plan_state TEXT NOT NULL CHECK(plan_state IN ('PREPARED','CONFIRMED','INVALIDATED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 2 AND 9223372036854775807),
 created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
 updated_at TEXT NOT NULL CHECK(length(CAST(updated_at AS BLOB))=30 AND updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND updated_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(updated_at,1,19),'+0 days') IS substr(updated_at,1,19) AND updated_at>=created_at),
 job BLOB NOT NULL CHECK(length(job) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans_v2(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_plans_v2 (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,environment TEXT NOT NULL,
 nonce_generation INTEGER NOT NULL CHECK(nonce_generation BETWEEN 1 AND 9223372036854775807),
 plan_version INTEGER NOT NULL CHECK(plan_version=1),
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 intent_hash BLOB NOT NULL CHECK(length(intent_hash)=32 AND intent_hash!=zeroblob(32)),
 agent_id TEXT NOT NULL,credential_version INTEGER NOT NULL CHECK(credential_version BETWEEN 1 AND 9223372036854775807),
 binding_version INTEGER NOT NULL CHECK(binding_version BETWEEN 1 AND 9223372036854775807),
 idempotency_key TEXT NOT NULL,client_request_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 initial_job BLOB NOT NULL CHECK(length(initial_job) BETWEEN 1 AND 16384),
 intent BLOB NOT NULL CHECK(length(intent) BETWEEN 1 AND 71680),
 plan BLOB NOT NULL CHECK(length(plan) BETWEEN 1 AND 98304),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 event_id TEXT NOT NULL,prepared_at TEXT NOT NULL CHECK(length(CAST(prepared_at AS BLOB))=30 AND prepared_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND prepared_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(prepared_at,1,19),'+0 days') IS substr(prepared_at,1,19)),
 kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(kind='AUTHENTICATED_REQUEST'),
 PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,wallet_id,agent_id,credential_version,idempotency_key),
 UNIQUE(instance_id,operation_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_jobs_v2(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,request_id) REFERENCES nonce_allocations(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,wallet_id,kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,event_id) REFERENCES transaction_events_v2(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_events_v2 (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,request_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence=1),kind TEXT NOT NULL CHECK(kind='PREPARED'),
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 job_version INTEGER NOT NULL CHECK(job_version=2),created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
 PRIMARY KEY(instance_id,event_id),UNIQUE(instance_id,request_id,sequence),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans_v2(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_validities (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9223372036854775807),
 valid_until TEXT CHECK(valid_until IS NULL OR length(valid_until)=30),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans_v2(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_abort_events (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 2048),
 principal_type TEXT NOT NULL CHECK(principal_type IN ('agent','owner')),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES nonce_release_checkpoints(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_confirmations (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 73728),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 confirmed_job BLOB NOT NULL CHECK(length(confirmed_job) BETWEEN 1 AND 16384),
 operation_id TEXT NOT NULL,kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(kind='AUTHENTICATED_REQUEST'),
 event_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,event_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_plans_v2(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id,kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,event_id) REFERENCES transaction_confirmation_events(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE transaction_confirmation_events (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,request_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence=2),
 kind TEXT NOT NULL CHECK(kind='AGENT_CONFIRMED'),
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32 AND proof_hash!=zeroblob(32)),
 job_version INTEGER NOT NULL CHECK(job_version=3),
 created_at TEXT NOT NULL CHECK(length(created_at)=30),
 PRIMARY KEY(instance_id,event_id),UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_confirmations(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE audit_heads (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,actor TEXT NOT NULL CHECK(actor IN ('local','policy')),
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9223372036854775807),
 event_hash BLOB NOT NULL CHECK(length(event_hash)=32 AND event_hash!=zeroblob(32)),
 PRIMARY KEY(instance_id,wallet_id,actor),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE signed_audit_events (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,actor TEXT NOT NULL CHECK(actor IN ('local','policy')),
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9223372036854775807),
 event_hash BLOB NOT NULL CHECK(length(event_hash)=32 AND event_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 4096),
 PRIMARY KEY(instance_id,event_id),UNIQUE(instance_id,wallet_id,actor,sequence),
 FOREIGN KEY(instance_id,wallet_id,actor) REFERENCES audit_heads(instance_id,wallet_id,actor) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE event_outbox (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,actor TEXT NOT NULL CHECK(actor IN ('local','policy')),
 destination TEXT NOT NULL,destination_kind TEXT NOT NULL CHECK(destination_kind IN ('CLI','WEBHOOK','MIRROR')),
 event_hash BLOB NOT NULL CHECK(length(event_hash)=32 AND event_hash!=zeroblob(32)),
 state TEXT NOT NULL CHECK(state IN ('READY','CLAIMED','DELIVERED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 generation INTEGER NOT NULL CHECK(generation BETWEEN 0 AND 9223372036854775807 AND generation<=version),
 worker_id TEXT NOT NULL,lease_until TEXT NOT NULL,next_at TEXT NOT NULL,reason TEXT NOT NULL,
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,event_id,destination),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id)
) STRICT;

CREATE TABLE critical_journal_heads (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,actor TEXT NOT NULL CHECK(actor IN ('local','policy')),
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9223372036854775807),
 record_hash BLOB NOT NULL CHECK(length(record_hash)=32 AND record_hash!=zeroblob(32)),
 PRIMARY KEY(instance_id,wallet_id,actor),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE signed_critical_records (
 instance_id TEXT NOT NULL,event_id TEXT NOT NULL,wallet_id TEXT NOT NULL,actor TEXT NOT NULL CHECK(actor IN ('local','policy')),
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 9223372036854775807),
 record_hash BLOB NOT NULL CHECK(length(record_hash)=32 AND record_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 4096),
 PRIMARY KEY(instance_id,event_id),UNIQUE(instance_id,wallet_id,actor,sequence),
 FOREIGN KEY(instance_id,wallet_id,actor) REFERENCES critical_journal_heads(instance_id,wallet_id,actor) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id)
) STRICT;

CREATE TABLE quota_heads (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,environment TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 entry_count INTEGER NOT NULL CHECK(entry_count BETWEEN 1 AND 100000),
 updated_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE quota_entries (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('RESERVED','EXPOSURE_LOCKED','RELEASED','SETTLED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 3),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id),UNIQUE(instance_id,wallet_id,reservation_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES quota_heads(instance_id,wallet_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_jobs_v2(instance_id,request_id)
) STRICT;

CREATE TABLE authorization_receipts (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 event_id TEXT NOT NULL,
 receipt_hash BLOB NOT NULL CHECK(length(receipt_hash)=32 AND receipt_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES quota_entries(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE quota_releases (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,event_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id),UNIQUE(instance_id,event_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES quota_entries(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE exposure_receipts (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,attempt_id TEXT NOT NULL,
 receipt_hash BLOB NOT NULL CHECK(length(receipt_hash)=32 AND receipt_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,request_id),UNIQUE(instance_id,attempt_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES authorization_receipts(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE signing_gate_records (
 instance_id TEXT NOT NULL,attempt_id TEXT NOT NULL,request_id TEXT NOT NULL,event_id TEXT NOT NULL,
 exposure_hash BLOB NOT NULL CHECK(length(exposure_hash)=32 AND exposure_hash!=zeroblob(32)),
 journal_hash BLOB NOT NULL CHECK(length(journal_hash)=32 AND journal_hash!=zeroblob(32)),
 version INTEGER NOT NULL CHECK(version=1),
 PRIMARY KEY(instance_id,attempt_id),UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES exposure_receipts(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE quota_settlements (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,event_id TEXT NOT NULL,
 record_hash BLOB NOT NULL CHECK(length(record_hash)=32 AND record_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES exposure_receipts(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE broadcast_report_heads (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 1024),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES exposure_receipts(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE broadcast_observations (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,report_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 1024),
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 4096),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 body_hash BLOB NOT NULL CHECK(length(body_hash)=32),proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32),
 operation_id TEXT NOT NULL,created_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id,report_id),UNIQUE(instance_id,request_id,sequence),
 FOREIGN KEY(instance_id,request_id) REFERENCES broadcast_report_heads(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,operation_id) REFERENCES authenticated_operation_records(instance_id,operation_id)
) STRICT;

CREATE TABLE nonce_repair_grants (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,grant_id TEXT NOT NULL,
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 8192),proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 grant_hash BLOB NOT NULL CHECK(length(grant_hash)=32),operation_id TEXT NOT NULL,created_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,grant_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,operation_id) REFERENCES authenticated_operation_records(instance_id,operation_id)
) STRICT;

CREATE TABLE replacement_records (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 principal_type TEXT NOT NULL CHECK(principal_type IN ('agent','owner')),principal_id TEXT NOT NULL,credential_version INTEGER NOT NULL,
 idempotency_key TEXT NOT NULL,anchor_request_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=1),
 state TEXT NOT NULL CHECK(state IN ('PREPARED','CONFIRMED','AUTHORIZED','EXPOSED','ABORTED','SETTLED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 2 AND 6),plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 262144),
 PRIMARY KEY(instance_id,request_id),UNIQUE(instance_id,wallet_id,principal_type,principal_id,credential_version,idempotency_key),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,anchor_request_id) REFERENCES nonce_allocations(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE replacement_certificates (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,stage TEXT NOT NULL CHECK(stage IN ('AUTHORIZATION','EXPOSURE')),
 event_id TEXT NOT NULL,attempt_id TEXT,receipt_hash BLOB NOT NULL CHECK(length(receipt_hash)=32),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id,stage),UNIQUE(instance_id,attempt_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES replacement_records(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE quota_variant_entries (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('RESERVED','EXPOSURE_LOCKED','RELEASED','SETTLED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 3),encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id),UNIQUE(instance_id,wallet_id,reservation_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES replacement_records(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES quota_heads(instance_id,wallet_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE replacement_abort_records (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,expected_version INTEGER NOT NULL,
 proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32),operation_id TEXT NOT NULL,event_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES replacement_records(instance_id,request_id),
 FOREIGN KEY(instance_id,operation_id) REFERENCES authenticated_operation_records(instance_id,operation_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE replacement_nonce_releases (
 instance_id TEXT NOT NULL,anchor_request_id TEXT NOT NULL,trigger_request_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=1),
 PRIMARY KEY(instance_id,anchor_request_id),
 FOREIGN KEY(instance_id,anchor_request_id) REFERENCES nonce_allocations(instance_id,request_id),
 FOREIGN KEY(instance_id,trigger_request_id) REFERENCES replacement_abort_records(instance_id,request_id)
) STRICT;

CREATE TABLE broadcast_report_heads_v2 (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 1024),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE broadcast_observations_v2 (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,report_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 1024),
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 4096),proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 body_hash BLOB NOT NULL CHECK(length(body_hash)=32),proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32),
 operation_id TEXT NOT NULL,created_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id,report_id),UNIQUE(instance_id,request_id,sequence),
 FOREIGN KEY(instance_id,request_id) REFERENCES broadcast_report_heads_v2(instance_id,request_id) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(instance_id,operation_id) REFERENCES authenticated_operation_records(instance_id,operation_id)
) STRICT;

CREATE TABLE nonce_finalizations (
 instance_id TEXT NOT NULL,chain_namespace TEXT NOT NULL,chain_id TEXT NOT NULL,normalized_address TEXT NOT NULL,nonce BLOB NOT NULL CHECK(length(nonce)=8),
 wallet_id TEXT NOT NULL,anchor_request_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=1),slot_version INTEGER NOT NULL CHECK(slot_version>=2),
 record_hash BLOB NOT NULL CHECK(length(record_hash)=32),encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 131072),
 event_id TEXT NOT NULL,external INTEGER NOT NULL CHECK(external IN (0,1)),accepted_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address,nonce),
 FOREIGN KEY(instance_id,anchor_request_id) REFERENCES nonce_allocations(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE nonce_group_resolutions (
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,record_hash BLOB NOT NULL CHECK(length(record_hash)=32),
 chain_namespace TEXT NOT NULL,chain_id TEXT NOT NULL,normalized_address TEXT NOT NULL,nonce BLOB NOT NULL CHECK(length(nonce)=8),
 disposition TEXT NOT NULL CHECK(disposition IN ('EXECUTED','SUPERSEDED','UNSIGNED_SUPERSEDED','ALREADY_SETTLED','ALREADY_RELEASED')),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address,nonce) REFERENCES nonce_finalizations(instance_id,chain_namespace,chain_id,normalized_address,nonce) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE chain_observation_snapshots (
 instance_id TEXT NOT NULL,chain_namespace TEXT NOT NULL,chain_id TEXT NOT NULL,normalized_address TEXT NOT NULL,nonce BLOB NOT NULL CHECK(length(nonce)=8),
 generation INTEGER NOT NULL CHECK(generation>=1),observation_hash BLOB NOT NULL CHECK(length(observation_hash)=32),encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 4096),
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address,nonce)
) STRICT;

CREATE TABLE nonce_account_quarantines (
 instance_id TEXT NOT NULL,chain_namespace TEXT NOT NULL,chain_id TEXT NOT NULL,normalized_address TEXT NOT NULL,
 reason TEXT NOT NULL CHECK(reason IN ('EXTERNAL_EXECUTION_UNACCOUNTED','FINALITY_CONTRADICTION')),
 PRIMARY KEY(instance_id,chain_namespace,chain_id,normalized_address),
 FOREIGN KEY(instance_id,chain_namespace,chain_id,normalized_address) REFERENCES nonce_accounts_v2(instance_id,chain_namespace,chain_id,normalized_address)
) STRICT;

CREATE TABLE local_management_requests (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 action TEXT NOT NULL,body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 8192),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 body_hash BLOB NOT NULL CHECK(length(body_hash)=32),
 command_hash BLOB NOT NULL CHECK(length(command_hash)=32),proof_hash BLOB NOT NULL CHECK(length(proof_hash)=32),
 target_version INTEGER NOT NULL CHECK(target_version BETWEEN 0 AND 9223372036854775807),
 created_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,operation_id),
 FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id)
) STRICT;

CREATE TABLE local_wallet_activation_intents (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id,operation_id) REFERENCES local_management_requests(instance_id,wallet_id,operation_id)
) STRICT;

CREATE TABLE local_management_artifacts (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,artifact_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 package BLOB NOT NULL CHECK(length(package) BETWEEN 1 AND 16384),
 package_hash BLOB NOT NULL CHECK(length(package_hash)=32),created_at TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,artifact_id),
 FOREIGN KEY(instance_id,wallet_id,operation_id) REFERENCES local_management_requests(instance_id,wallet_id,operation_id)
) STRICT;

CREATE TABLE pairing_sessions (
 instance_id TEXT NOT NULL,pairing_id TEXT NOT NULL CHECK(length(pairing_id)=64 AND pairing_id NOT GLOB '*[^0-9a-f]*'),
 creation_operation_id TEXT NOT NULL,scope_wallet_id TEXT NOT NULL DEFAULT '' CHECK(scope_wallet_id=''),operation_kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(operation_kind='AUTHENTICATED_REQUEST'),
 environment TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('CREATED','AUTHORIZED','CONNECTING','COMMITTING','ACTIVE','FAILED','EXPIRED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 32),attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 5),
 issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,
 session BLOB NOT NULL CHECK(length(session) BETWEEN 1 AND 8192),checkpoint_hash BLOB NOT NULL CHECK(length(checkpoint_hash)=32),
 PRIMARY KEY(instance_id,pairing_id),UNIQUE(instance_id,creation_operation_id),
 CHECK(issued_at>0 AND expires_at>issued_at AND expires_at-issued_at<=300000 AND updated_at>=issued_at),
 FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id),
 FOREIGN KEY(instance_id,scope_wallet_id,operation_kind,creation_operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id)
) STRICT;

CREATE TABLE pairing_session_events (
 instance_id TEXT NOT NULL,pairing_id TEXT NOT NULL,version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 32),
 operation_id TEXT NOT NULL,scope_wallet_id TEXT NOT NULL DEFAULT '' CHECK(scope_wallet_id=''),operation_kind TEXT NOT NULL DEFAULT 'AUTHENTICATED_REQUEST' CHECK(operation_kind='AUTHENTICATED_REQUEST'),
 checkpoint BLOB NOT NULL CHECK(length(checkpoint) BETWEEN 1 AND 12288),
 device_proof BLOB NOT NULL CHECK(length(device_proof) BETWEEN 1 AND 16384),
 owner_proof BLOB NOT NULL CHECK(length(owner_proof) BETWEEN 1 AND 8192),
 request_body BLOB NOT NULL CHECK(length(request_body) BETWEEN 1 AND 8192),
 event_hash BLOB NOT NULL CHECK(length(event_hash)=32),
 PRIMARY KEY(instance_id,pairing_id,version),UNIQUE(instance_id,operation_id),
 FOREIGN KEY(instance_id,pairing_id) REFERENCES pairing_sessions(instance_id,pairing_id),
 FOREIGN KEY(instance_id,scope_wallet_id,operation_kind,operation_id) REFERENCES authenticated_operation_records(instance_id,wallet_id,kind,operation_id)
) STRICT;

CREATE TABLE peer_records (
 instance_id TEXT NOT NULL,kind TEXT NOT NULL,record_id TEXT NOT NULL,pairing_id TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 65536),proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 16384),
 hash BLOB NOT NULL CHECK(length(hash)=32),
 PRIMARY KEY(instance_id,kind,record_id),
 FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id)
) STRICT;

CREATE TABLE peer_record_events (
 instance_id TEXT NOT NULL,kind TEXT NOT NULL,record_id TEXT NOT NULL,version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9223372036854775807),
 record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 65536),proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 16384),hash BLOB NOT NULL CHECK(length(hash)=32),
 PRIMARY KEY(instance_id,kind,record_id,version),
 FOREIGN KEY(instance_id,kind,record_id) REFERENCES peer_records(instance_id,kind,record_id)
) STRICT;

CREATE TABLE peer_request_receipts (
 instance_id TEXT NOT NULL,source_instance_id TEXT NOT NULL,message_id TEXT NOT NULL,
 request_hash BLOB NOT NULL CHECK(length(request_hash)=32),request BLOB NOT NULL CHECK(length(request) BETWEEN 1 AND 131072),response BLOB NOT NULL CHECK(length(response) BETWEEN 1 AND 131072),
 PRIMARY KEY(instance_id,source_instance_id,message_id),
 FOREIGN KEY(instance_id) REFERENCES instance_metadata(instance_id)
) STRICT;

CREATE TABLE mpc_sessions (
    session_id TEXT PRIMARY KEY NOT NULL CHECK(length(session_id)=64 AND session_id NOT GLOB '*[^0-9a-f]*' AND session_id != lower(hex(zeroblob(32)))),
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    descriptor BLOB NOT NULL CHECK(length(descriptor) BETWEEN 1 AND 8192),
    descriptor_hash BLOB NOT NULL CHECK(length(descriptor_hash)=32),
    state TEXT NOT NULL CHECK(state IN ('CREATED','OPENING','AUTHENTICATED','RUNNING','COMPLETED','ABORTED','UNKNOWN')),
    version INTEGER NOT NULL CHECK(version>0),
    updated_at INTEGER NOT NULL CHECK(updated_at>0),
    lease_until INTEGER NOT NULL CHECK(lease_until>0),
    failure TEXT NOT NULL,
    outcome BLOB NOT NULL CHECK(length(outcome)=32), retirement_id TEXT REFERENCES mpc_keygen_retry_grants(previous_id) CHECK(retirement_id IS NULL OR (state='UNKNOWN' AND retirement_id=session_id)), committed_creation TEXT REFERENCES mpc_active_configs(session_id) CHECK(committed_creation IS NULL OR (state='UNKNOWN' AND retirement_id IS NULL AND committed_creation=session_id)), delivered_sign TEXT REFERENCES mpc_result_dispositions(session_id) CHECK(delivered_sign IS NULL OR delivered_sign=session_id), closed_quota TEXT REFERENCES mpc_quota_resolutions(session_id) CHECK(closed_quota IS NULL OR closed_quota=session_id), peer_quota TEXT REFERENCES mpc_remote_quota_closures(session_id) CHECK(peer_quota IS NULL OR peer_quota=session_id), committed_refresh TEXT REFERENCES refresh_operations(session_id)
 CHECK(committed_refresh IS NULL OR (state='UNKNOWN' AND committed_refresh=session_id)), recovery_fence TEXT REFERENCES device_recoveries(recovery_id),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_message_dedup (
    session_id TEXT NOT NULL REFERENCES mpc_sessions(session_id),
    sender_party TEXT NOT NULL,
    message_id TEXT NOT NULL,
    round INTEGER NOT NULL CHECK(round BETWEEN 0 AND 65535),
    header_hash BLOB NOT NULL CHECK(length(header_hash)=32),
    payload_hash BLOB NOT NULL CHECK(length(payload_hash)=32),
    PRIMARY KEY(session_id,sender_party,message_id)
) STRICT;

CREATE TABLE mpc_execution_starts (
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 creation_id TEXT,
 owner_hash BLOB CHECK(owner_hash IS NULL OR length(owner_hash)=32),
 legacy INTEGER NOT NULL CHECK(legacy IN (0,1)),
 UNIQUE(creation_id,owner_hash),
 CHECK((creation_id IS NULL)=(owner_hash IS NULL))
) STRICT;

CREATE TABLE mpc_opening_stops (
 session_id TEXT PRIMARY KEY,
 next_id TEXT NOT NULL UNIQUE, next_hash BLOB NOT NULL CHECK(length(next_hash)=32),
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, key_ref TEXT NOT NULL,
 descriptor BLOB NOT NULL CHECK(length(descriptor) BETWEEN 1 AND 8192),
 descriptor_hash BLOB NOT NULL CHECK(length(descriptor_hash)=32),
 state TEXT NOT NULL CHECK(state='UNKNOWN'), version INTEGER NOT NULL,
 updated_at INTEGER NOT NULL, lease_until INTEGER NOT NULL, failure TEXT NOT NULL,
 outcome BLOB NOT NULL CHECK(outcome=zeroblob(32)),
 local_receipt BLOB, policy_receipt BLOB,
 CHECK((local_receipt IS NULL)=(policy_receipt IS NULL)),
 CHECK(local_receipt IS NULL OR (length(local_receipt) BETWEEN 1 AND 8192 AND length(policy_receipt) BETWEEN 1 AND 8192))
) STRICT;

CREATE TABLE mpc_keygen_events (
 cursor INTEGER PRIMARY KEY AUTOINCREMENT,
 wallet_id TEXT NOT NULL, binding_hash BLOB NOT NULL CHECK(length(binding_hash)=32),
 creation_id TEXT NOT NULL, session_id TEXT NOT NULL, descriptor_hash BLOB NOT NULL CHECK(length(descriptor_hash)=32),
 version INTEGER NOT NULL CHECK(version>0), state TEXT NOT NULL CHECK(state IN ('CREATED','OPENING','AUTHENTICATED','RUNNING','COMPLETED','ABORTED','UNKNOWN')),
 failure TEXT NOT NULL, outcome BLOB NOT NULL CHECK(length(outcome)=32),
 updated_at INTEGER NOT NULL CHECK(updated_at>0), start_allocated INTEGER NOT NULL CHECK(start_allocated IN (0,1)),
 kind TEXT NOT NULL DEFAULT 'SESSION_STATE' CHECK(kind IN ('SESSION_STATE','OWNER_REAUTH_REQUIRED','REAUTH_RECORDED')),
 successor_id TEXT NOT NULL DEFAULT '',
 proposal BLOB, local_retirement BLOB, policy_retirement BLOB,
 CHECK((kind='SESSION_STATE' AND successor_id='') OR (kind!='SESSION_STATE' AND length(successor_id)=64)),
 CHECK((kind='OWNER_REAUTH_REQUIRED' AND proposal IS NOT NULL AND length(proposal) BETWEEN 97 AND 224
 AND local_retirement IS NOT NULL AND length(local_retirement) BETWEEN 1 AND 8192 AND policy_retirement IS NOT NULL AND length(policy_retirement) BETWEEN 1 AND 8192)
 OR (kind!='OWNER_REAUTH_REQUIRED' AND proposal IS NULL AND local_retirement IS NULL AND policy_retirement IS NULL)),
 UNIQUE(session_id,version,kind)
) STRICT;

CREATE TABLE mpc_keygen_retry_grants (
 previous_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 next_id TEXT NOT NULL UNIQUE CHECK(next_id!=previous_id),
 current_id TEXT NOT NULL UNIQUE CHECK(current_id!=previous_id),
 intent_hash TEXT NOT NULL UNIQUE CHECK(length(intent_hash)=64),
 pairing_id TEXT NOT NULL CHECK(length(pairing_id)=64),
 owner_proof BLOB NOT NULL CHECK(length(owner_proof) BETWEEN 1 AND 8192),
 local_receipt BLOB NOT NULL CHECK(length(local_receipt) BETWEEN 1 AND 8192),
 policy_receipt BLOB NOT NULL CHECK(length(policy_receipt) BETWEEN 1 AND 8192),
 valid_from INTEGER NOT NULL CHECK(valid_from>0),
 valid_until INTEGER NOT NULL CHECK(valid_until>valid_from)
) STRICT;

CREATE TABLE owner_wallet_tasks (
 instance_id TEXT NOT NULL REFERENCES instance_metadata(instance_id),
 task_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('WALLET_CREATE','WALLET_BIND','KEYGEN')),
 pairing_id TEXT NOT NULL, establish_pair INTEGER NOT NULL CHECK(establish_pair IN (0,1)),
 wallet_id TEXT NOT NULL, key_ref TEXT NOT NULL,
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 8192),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 phase TEXT NOT NULL CHECK(phase IN ('AUTHORIZED','PEER_CONFIRMED','WALLET_CONFIRMED')),
 session_id TEXT CHECK(session_id IS NULL OR length(session_id)=64),
 PRIMARY KEY(instance_id,task_id)
) STRICT;

CREATE TABLE owner_task_events (
 cursor INTEGER PRIMARY KEY, instance_id TEXT NOT NULL, task_id TEXT NOT NULL, phase TEXT NOT NULL,
 UNIQUE(instance_id,task_id,phase), FOREIGN KEY(instance_id,task_id) REFERENCES owner_wallet_tasks(instance_id,task_id)
) STRICT;

CREATE TABLE owner_task_renewals (
 instance_id TEXT NOT NULL, task_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 64),
 body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 8192),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,task_id,generation),
 FOREIGN KEY(instance_id,task_id) REFERENCES owner_wallet_tasks(instance_id,task_id)
) STRICT;

CREATE TABLE mpc_creation_slots (
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, task_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id), UNIQUE(instance_id,task_id),
 FOREIGN KEY(instance_id,task_id) REFERENCES owner_wallet_tasks(instance_id,task_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_config_candidates (
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 instance_id TEXT NOT NULL, task_id TEXT NOT NULL, descriptor_hash BLOB NOT NULL CHECK(length(descriptor_hash)=32),
 config_id BLOB NOT NULL CHECK(length(config_id)=32), root_public BLOB NOT NULL CHECK(length(root_public)=33),
 chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32), envelope_hash BLOB NOT NULL CHECK(length(envelope_hash)=32),
 UNIQUE(instance_id,task_id), FOREIGN KEY(instance_id,task_id) REFERENCES mpc_creation_slots(instance_id,task_id)
) STRICT;

CREATE TABLE mpc_root_owners (
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, root_public BLOB NOT NULL CHECK(length(root_public)=33),
 chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),
 PRIMARY KEY(instance_id,root_public,chain_hash), UNIQUE(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES mpc_creation_slots(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_config_backups (
 session_id TEXT PRIMARY KEY REFERENCES mpc_config_candidates(session_id),
 package BLOB NOT NULL CHECK(length(package) BETWEEN 144 AND 32768),
 package_hash BLOB NOT NULL CHECK(length(package_hash)=32),
 verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1))
) STRICT;

CREATE TABLE mpc_active_configs (
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, session_id TEXT UNIQUE NOT NULL REFERENCES mpc_config_candidates(session_id),
 config_id BLOB NOT NULL CHECK(length(config_id)=32), PRIMARY KEY(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES mpc_root_owners(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_disposition_proofs (
 session_id TEXT NOT NULL REFERENCES mpc_sessions(session_id), role TEXT NOT NULL CHECK(role IN ('local','policy')),
 next_id TEXT NOT NULL, proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192),
 PRIMARY KEY(session_id,role), UNIQUE(next_id,role)
) STRICT;

CREATE TABLE mpc_backup_attestations (
 session_id TEXT PRIMARY KEY REFERENCES mpc_config_backups(session_id),
 proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 8192)
) STRICT;

CREATE TABLE "address_derivation_cursors" (
    instance_id TEXT NOT NULL,
    scope_hash BLOB NOT NULL CHECK(length(scope_hash)=32 AND scope_hash!=zeroblob(32)),
    wallet_id TEXT NOT NULL,
    next_index INTEGER NOT NULL CHECK(next_index BETWEEN 1 AND 2147483648),
    version INTEGER NOT NULL CHECK(version=next_index),
    PRIMARY KEY(instance_id,scope_hash),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE "wallet_addresses" (
    instance_id TEXT NOT NULL,
    wallet_id TEXT NOT NULL,
    address_id TEXT NOT NULL CHECK(length(CAST(address_id AS BLOB)) BETWEEN 1 AND 128 AND address_id GLOB '[A-Za-z0-9]*' AND address_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(address_id,char(0))=0),
    operation_id TEXT NOT NULL CHECK(length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 128 AND operation_id GLOB '[A-Za-z0-9]*' AND operation_id NOT GLOB '*[^A-Za-z0-9_.:-]*' AND instr(operation_id,char(0))=0),
    chain_namespace TEXT NOT NULL CHECK(chain_namespace='eip155'),
    chain_id TEXT NOT NULL CHECK(length(CAST(chain_id AS BLOB)) BETWEEN 1 AND 78 AND instr(chain_id,char(0))=0 AND chain_id NOT GLOB '*[^0-9]*' AND substr(chain_id,1,1) BETWEEN '1' AND '9'),
    profile_id TEXT NOT NULL CHECK(profile_id='evm/eip1559/v1'),
    rules_version INTEGER NOT NULL CHECK(rules_version=1),
    key_ref TEXT NOT NULL,
    root_identity_hash BLOB NOT NULL CHECK(length(root_identity_hash)=32 AND root_identity_hash!=zeroblob(32)),
    backend_id TEXT NOT NULL CHECK(backend_id IN ('local-hd/secp256k1/v1','mpc/taurus-cmp/v1')),
    derivation_scheme TEXT NOT NULL CHECK(derivation_scheme='bip32/secp256k1/v1'),
    prefix TEXT NOT NULL CHECK(length(prefix) BETWEEN 1 AND 3061),
    scope_hash BLOB NOT NULL CHECK(length(scope_hash)=32 AND scope_hash!=zeroblob(32)),
    child_index INTEGER NOT NULL CHECK(child_index BETWEEN 0 AND 2147483647),
    path TEXT NOT NULL CHECK(length(path) BETWEEN 3 AND 3061),
    public_key BLOB NOT NULL CHECK(length(public_key)=33 AND substr(public_key,1,1) IN (x'02',x'03')),
    normalized_address TEXT NOT NULL CHECK(length(CAST(normalized_address AS BLOB))=42 AND instr(normalized_address,char(0))=0 AND substr(normalized_address,1,2)='0x' AND substr(normalized_address,3) NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state='ALLOCATED'),
    version INTEGER NOT NULL CHECK(version=1),
    created_at TEXT NOT NULL CHECK(length(CAST(created_at AS BLOB))=30 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z' AND created_at>'0001-01-01T00:00:00.000000000Z' AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 days') IS substr(created_at,1,19)),
    active_config_id BLOB CHECK((backend_id='local-hd/secp256k1/v1' AND active_config_id IS NULL) OR (backend_id='mpc/taurus-cmp/v1' AND active_config_id IS NOT NULL AND length(active_config_id)=32 AND active_config_id!=zeroblob(32))),
    PRIMARY KEY(instance_id,wallet_id,address_id),
    UNIQUE(instance_id,operation_id),
    UNIQUE(instance_id,chain_namespace,chain_id,normalized_address),
    UNIQUE(instance_id,wallet_id,key_ref,chain_namespace,chain_id,path),
    UNIQUE(instance_id,scope_hash,child_index),
    FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_quota_entries (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, wallet_id TEXT NOT NULL,
 reservation_id TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('RESERVED','EXPOSURE_LOCKED','RELEASED','SETTLED')),
 version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 3),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,request_id), UNIQUE(instance_id,wallet_id,reservation_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES quota_heads(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_spend_addresses (
 instance_id TEXT NOT NULL, chain_id TEXT NOT NULL, address TEXT NOT NULL,
 wallet_id TEXT NOT NULL, key_ref TEXT NOT NULL, path TEXT NOT NULL,
 PRIMARY KEY(instance_id,chain_id,address),
 UNIQUE(instance_id,wallet_id,key_ref,chain_id,path),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_exposure_receipts (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, wallet_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
 receipt_hash BLOB NOT NULL CHECK(length(receipt_hash)=32 AND receipt_hash!=zeroblob(32)),
 encoded BLOB NOT NULL CHECK(length(encoded) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,request_id), UNIQUE(instance_id,attempt_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_quota_entries(instance_id,request_id)
) STRICT;

CREATE TABLE mpc_signing_gate_records (
 instance_id TEXT NOT NULL, attempt_id TEXT NOT NULL, request_id TEXT NOT NULL, event_id TEXT NOT NULL,
 exposure_hash BLOB NOT NULL CHECK(length(exposure_hash)=32 AND exposure_hash!=zeroblob(32)),
 journal_hash BLOB NOT NULL CHECK(length(journal_hash)=32 AND journal_hash!=zeroblob(32)),
 version INTEGER NOT NULL CHECK(version=1),
 PRIMARY KEY(instance_id,attempt_id), UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_exposure_receipts(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_audit_events(instance_id,event_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE mpc_signature_checkpoints (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, wallet_id TEXT NOT NULL, session_id TEXT NOT NULL,
 plan_hash BLOB NOT NULL CHECK(length(plan_hash)=32 AND plan_hash!=zeroblob(32)),
 signature_hash BLOB NOT NULL CHECK(length(signature_hash)=32 AND signature_hash!=zeroblob(32)),
 secret_scope TEXT NOT NULL CHECK(secret_scope='wallet'),
 secret_type TEXT NOT NULL CHECK(secret_type='raw-transaction'),
 logical_key TEXT NOT NULL CHECK(length(CAST(logical_key AS BLOB)) BETWEEN 1 AND 128),
 PRIMARY KEY(instance_id,request_id), UNIQUE(instance_id,session_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id),
 FOREIGN KEY(session_id) REFERENCES mpc_sessions(session_id),
 FOREIGN KEY(secret_scope,instance_id,wallet_id,secret_type,logical_key) REFERENCES encrypted_secret_blobs(secret_scope,instance_id,wallet_id,secret_type,logical_key)
) STRICT;

CREATE TABLE mpc_result_dispositions(
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='SIGN_RESULT_RECEIVED'),
 UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,kind,request_id) REFERENCES peer_records(instance_id,kind,record_id)
) STRICT;

CREATE TABLE mpc_evidence_plans (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, plan BLOB NOT NULL,
 observation_start INTEGER NOT NULL CHECK(observation_start>=0),
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_quota_entries(instance_id,request_id)
) STRICT;

CREATE TABLE mpc_quota_resolutions (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL, session_id TEXT NOT NULL,
 event_id TEXT NOT NULL, record BLOB NOT NULL,
 PRIMARY KEY(instance_id,request_id), UNIQUE(session_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_quota_entries(instance_id,request_id),
 FOREIGN KEY(instance_id,event_id) REFERENCES signed_critical_records(instance_id,event_id)
) STRICT;

CREATE TABLE mpc_remote_quota_closures (
 session_id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, request_id TEXT NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('RELEASED','SETTLED')), kind TEXT NOT NULL CHECK(kind='SIGN_QUOTA_DECISION'),
 UNIQUE(instance_id,request_id),
 FOREIGN KEY(instance_id,kind,request_id) REFERENCES peer_records(instance_id,kind,record_id)
) STRICT;

CREATE TABLE mpc_nonce_outcomes (
 instance_id TEXT NOT NULL, anchor_id TEXT NOT NULL, request_id TEXT NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('RELEASED','SETTLED')),
 PRIMARY KEY(instance_id,anchor_id),
 FOREIGN KEY(instance_id,anchor_id) REFERENCES nonce_allocations(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_remote_quota_closures(instance_id,request_id)
) STRICT;

CREATE TABLE recovery_packages_metadata (
 instance_id TEXT NOT NULL,
 wallet_id TEXT NOT NULL,
 package_id TEXT NOT NULL CHECK(length(package_id)=64),
 metadata BLOB NOT NULL CHECK(length(metadata) BETWEEN 1 AND 8192),
 PRIMARY KEY(instance_id,wallet_id,package_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE recovery_candidates (
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, operation_id TEXT NOT NULL,
 package_id TEXT NOT NULL, candidate BLOB NOT NULL CHECK(length(candidate) BETWEEN 1 AND 131072),
 PRIMARY KEY(instance_id,wallet_id,operation_id),
 FOREIGN KEY(instance_id,wallet_id,package_id) REFERENCES recovery_packages_metadata(instance_id,wallet_id,package_id)
) STRICT;

CREATE TABLE backup_verifications (
 sequence INTEGER PRIMARY KEY,
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, operation_id TEXT NOT NULL,
 package_id TEXT NOT NULL, body_hash BLOB NOT NULL CHECK(length(body_hash)=32),
 state TEXT NOT NULL CHECK(state IN ('VERIFIED','VERIFY_FAILED','MISSING','UNAVAILABLE')),
 checked_at TEXT NOT NULL, identity BLOB NOT NULL CHECK(length(identity) BETWEEN 1 AND 8192),
 UNIQUE(instance_id,wallet_id,operation_id),
 FOREIGN KEY(instance_id,wallet_id,package_id) REFERENCES recovery_packages_metadata(instance_id,wallet_id,package_id)
) STRICT;

CREATE TABLE refresh_operations(
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,
 creation_id TEXT NOT NULL, command BLOB NOT NULL,proof BLOB NOT NULL,
 finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0,1)),
 packet BLOB CHECK(length(packet) BETWEEN 144 AND 32768)
) STRICT;

CREATE TABLE refresh_statements(
 session_id TEXT NOT NULL REFERENCES refresh_operations(session_id),
 step INTEGER NOT NULL CHECK(step BETWEEN 1 AND 6), statement BLOB NOT NULL CHECK(length(statement) BETWEEN 1 AND 8192),
 PRIMARY KEY(session_id,step)
) STRICT;

CREATE TABLE refresh_archives(
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,config_id BLOB NOT NULL CHECK(length(config_id)=32),
 source_session TEXT NOT NULL REFERENCES mpc_sessions(session_id), superseded_by TEXT NOT NULL REFERENCES refresh_operations(session_id),
 PRIMARY KEY(instance_id,wallet_id,config_id)
) STRICT;

CREATE TABLE device_recoveries(
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, recovery_id TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 16384),
 PRIMARY KEY(instance_id,wallet_id), FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE recovery_session_fences(
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 recovery_id TEXT NOT NULL REFERENCES device_recoveries(recovery_id)
) STRICT;

CREATE TABLE device_replacements(
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL, session_id TEXT PRIMARY KEY, intent BLOB NOT NULL,
 stage BLOB, confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN(0,1)),
 UNIQUE(instance_id,wallet_id), FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE replacement_candidates(
 session_id TEXT PRIMARY KEY REFERENCES device_replacements(session_id),
 descriptor_hash BLOB NOT NULL,config_id BLOB NOT NULL,root_public BLOB NOT NULL,chain_hash BLOB NOT NULL,envelope_hash BLOB NOT NULL
) STRICT;

CREATE TABLE replacement_root_owners(
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, root_public BLOB NOT NULL CHECK(length(root_public)=33),
 chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),
 PRIMARY KEY(instance_id,root_public,chain_hash), UNIQUE(instance_id,wallet_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES device_replacements(instance_id,wallet_id)
) STRICT;

CREATE TABLE recovery_cancellation_plans(
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, request_id TEXT NOT NULL,
 batch_hash BLOB NOT NULL CHECK(length(batch_hash)=32), plan_index INTEGER NOT NULL,
 record BLOB NOT NULL, PRIMARY KEY(instance_id,request_id),
 UNIQUE(instance_id,wallet_id,batch_hash,plan_index),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES device_replacements(instance_id,wallet_id)
) STRICT;

CREATE TABLE "mpc_refresh_candidates" (
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id),
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, key_ref TEXT NOT NULL, refresh_id TEXT NOT NULL,
 descriptor_hash BLOB NOT NULL CHECK(length(descriptor_hash)=32),
 old_config_id BLOB NOT NULL CHECK(length(old_config_id)=32),
 config_id BLOB NOT NULL CHECK(length(config_id)=32 AND config_id!=old_config_id),
 root_public BLOB NOT NULL CHECK(length(root_public)=33), chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),
 envelope_hash BLOB NOT NULL CHECK(length(envelope_hash)=32),
 UNIQUE(instance_id,refresh_id), UNIQUE(instance_id,wallet_id,old_config_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE "refresh_active_heads"(
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,session_id TEXT NOT NULL UNIQUE REFERENCES refresh_operations(session_id),
 PRIMARY KEY(instance_id,wallet_id), FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE worker_leases(
 instance_id TEXT NOT NULL REFERENCES instance_metadata(instance_id),
 worker TEXT NOT NULL,job TEXT NOT NULL,resource TEXT NOT NULL,token TEXT NOT NULL,
 until_ms INTEGER NOT NULL,next_ms INTEGER NOT NULL,attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 16),
 PRIMARY KEY(instance_id,worker,job)
) STRICT;

CREATE TABLE event_inbox(
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,source_instance TEXT NOT NULL,source_role TEXT NOT NULL,
 event_id TEXT NOT NULL,source_seq INTEGER NOT NULL,destination TEXT NOT NULL,kind TEXT NOT NULL,
 event_hash BLOB NOT NULL CHECK(length(event_hash)=32),audit_key BLOB NOT NULL CHECK(length(audit_key)=32),encoded BLOB NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,source_instance,source_role,event_id,destination),
 UNIQUE(instance_id,wallet_id,source_instance,source_role,source_seq,destination),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE mpc_chain_observations(
 instance_id TEXT NOT NULL,request_id TEXT NOT NULL,observation BLOB NOT NULL,
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES mpc_quota_entries(instance_id,request_id)
) STRICT;

CREATE TABLE maintenance_checks(
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,kind TEXT NOT NULL,subject TEXT NOT NULL,
 checked_at INTEGER NOT NULL,state TEXT NOT NULL,verified_at TEXT NOT NULL,locations TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,kind,subject),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE async_mpc_confirmations (
 instance_id TEXT NOT NULL, request_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,request_id),
 FOREIGN KEY(instance_id,request_id) REFERENCES transaction_confirmations(instance_id,request_id)
) STRICT;

CREATE TABLE agent_binding_drafts (
 instance_id TEXT NOT NULL, application_id TEXT NOT NULL,
 wallet_id TEXT NOT NULL, key_id BLOB NOT NULL CHECK(length(key_id)=32),
 body BLOB NOT NULL, proof BLOB,
 PRIMARY KEY(instance_id, application_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE agent_wallet_claims (
 instance_id TEXT NOT NULL, key_id BLOB NOT NULL CHECK(length(key_id)=32),
 public_key BLOB NOT NULL CHECK(length(public_key)=32), wallet_id TEXT NOT NULL,
 established INTEGER NOT NULL DEFAULT 0 CHECK(established IN (0,1)),
 PRIMARY KEY(instance_id,key_id),
 FOREIGN KEY(instance_id,wallet_id) REFERENCES wallet_metadata(instance_id,wallet_id)
) STRICT;

CREATE TABLE agent_install_holds (
 instance_id TEXT NOT NULL, operation_id TEXT NOT NULL, key_id BLOB NOT NULL,
 PRIMARY KEY(instance_id,operation_id),
 FOREIGN KEY(instance_id,key_id) REFERENCES agent_wallet_claims(instance_id,key_id)
) STRICT;

CREATE TABLE discovery_legacy_heads (
 instance_id TEXT NOT NULL, key_id BLOB NOT NULL, wallet_id TEXT NOT NULL, public_key BLOB NOT NULL,
 PRIMARY KEY(instance_id,key_id,wallet_id)
) STRICT;

CREATE TABLE agent_install_versions (
 instance_id TEXT NOT NULL, operation_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
 PRIMARY KEY(instance_id,operation_id),
 FOREIGN KEY(instance_id,operation_id) REFERENCES agent_install_holds(instance_id,operation_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE local_remote_completions (
 instance_id TEXT NOT NULL, wallet_id TEXT NOT NULL, operation_id TEXT NOT NULL,
 PRIMARY KEY(instance_id,wallet_id,operation_id),
 FOREIGN KEY(instance_id,wallet_id,operation_id) REFERENCES local_management_requests(instance_id,wallet_id,operation_id)
) STRICT;

CREATE TABLE protector_cleanup (
    secret_scope TEXT NOT NULL CHECK(secret_scope IN ('upgrade','instance','wallet')),
    instance_id TEXT NOT NULL REFERENCES instance_metadata(instance_id),
    wallet_id TEXT NOT NULL,
    through_version INTEGER NOT NULL CHECK(through_version >= 0),
    PRIMARY KEY(secret_scope,instance_id,wallet_id)
) STRICT;

CREATE TABLE inbox_delivery_order (
 delivery_id INTEGER PRIMARY KEY,
 instance_id TEXT NOT NULL,
 wallet_id TEXT NOT NULL,
 source_instance TEXT NOT NULL,
 source_role TEXT NOT NULL,
 event_id TEXT NOT NULL,
 destination TEXT NOT NULL,
 UNIQUE(instance_id,wallet_id,source_instance,source_role,event_id,destination),
 FOREIGN KEY(instance_id,wallet_id,source_instance,source_role,event_id,destination)
 REFERENCES event_inbox(instance_id,wallet_id,source_instance,source_role,event_id,destination)
) STRICT;

CREATE TABLE local_unlock_expiry (
 instance_id TEXT NOT NULL,wallet_id TEXT NOT NULL,operation_id TEXT NOT NULL,expires_at INTEGER NOT NULL CHECK(expires_at>0),
 PRIMARY KEY(instance_id,wallet_id,operation_id),
 FOREIGN KEY(instance_id,wallet_id,operation_id) REFERENCES local_remote_completions(instance_id,wallet_id,operation_id)
) STRICT;

CREATE TABLE mpc_running_times (
 session_id TEXT PRIMARY KEY REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,
 started_ms INTEGER NOT NULL CHECK(started_ms > 0)
) STRICT;

CREATE INDEX operation_records_scope_cursor
    ON operation_records(instance_id, wallet_id, operation_id);

CREATE INDEX idempotency_records_operation
    ON idempotency_records(instance_id, wallet_id, kind, operation_id);

CREATE UNIQUE INDEX owner_one_active ON owner_credentials(instance_id) WHERE status='ACTIVE';

CREATE UNIQUE INDEX device_one_active ON device_credentials(instance_id,device_id) WHERE status='ACTIVE';

CREATE UNIQUE INDEX device_subject_one_active ON device_credentials(instance_id,subject_instance_id) WHERE status='ACTIVE';

CREATE UNIQUE INDEX agent_wallet_one_active ON agent_credentials(instance_id,wallet_id) WHERE status='ACTIVE';

CREATE INDEX owner_key_lookup ON owner_credentials(instance_id,key_id,credential_version);

CREATE INDEX device_key_lookup ON device_credentials(instance_id,key_id,credential_version);

CREATE INDEX agent_key_lookup ON agent_credentials(instance_id,wallet_id,key_id,credential_version);

CREATE INDEX authenticated_operations_cursor ON authenticated_operation_records(instance_id,wallet_id,operation_id);

CREATE INDEX authenticated_idempotency_operation ON authenticated_idempotency_records(instance_id,wallet_id,kind,operation_id);

CREATE INDEX nonce_slots_by_state ON nonce_slots(instance_id,chain_namespace,chain_id,normalized_address,state,nonce);

CREATE INDEX outbox_due ON event_outbox(instance_id,wallet_id,actor,state,next_at,lease_until);

CREATE INDEX pairing_sessions_pending ON pairing_sessions(instance_id,state,expires_at);

CREATE INDEX mpc_keygen_task ON mpc_keygen_events(wallet_id,binding_hash,creation_id,cursor);

CREATE INDEX mpc_keygen_feed ON mpc_keygen_events(wallet_id,binding_hash,cursor);

CREATE UNIQUE INDEX mpc_keygen_proposed_id ON mpc_keygen_events(successor_id) WHERE kind='OWNER_REAUTH_REQUIRED';

CREATE INDEX mpc_retired_wallet ON mpc_sessions(wallet_id,retirement_id) WHERE retirement_id IS NOT NULL;

CREATE INDEX mpc_retired_key ON mpc_sessions(key_ref,retirement_id) WHERE retirement_id IS NOT NULL;

CREATE UNIQUE INDEX owner_task_pair ON owner_wallet_tasks(instance_id,pairing_id) WHERE establish_pair=1;

CREATE UNIQUE INDEX owner_task_keygen_wallet ON owner_wallet_tasks(instance_id,wallet_id) WHERE kind!='WALLET_BIND';

CREATE UNIQUE INDEX owner_task_keygen_key ON owner_wallet_tasks(instance_id,key_ref) WHERE kind!='WALLET_BIND';

CREATE INDEX mpc_quota_wallet ON mpc_quota_entries(instance_id,wallet_id,request_id);

CREATE INDEX mpc_unresolved_quota ON mpc_quota_entries(instance_id,request_id) WHERE state IN ('RESERVED','EXPOSURE_LOCKED');

CREATE INDEX recovery_verification_latest ON backup_verifications(instance_id,wallet_id,package_id,sequence DESC);

CREATE UNIQUE INDEX refresh_wallet_lock ON refresh_operations(instance_id,wallet_id) WHERE finished=0;

CREATE UNIQUE INDEX mpc_busy_wallet ON mpc_sessions(instance_id,wallet_id) WHERE recovery_fence IS NULL AND state NOT IN ('COMPLETED','ABORTED') AND retirement_id IS NULL AND committed_creation IS NULL AND committed_refresh IS NULL AND (state!='UNKNOWN' OR (delivered_sign IS NULL AND closed_quota IS NULL AND peer_quota IS NULL));

CREATE UNIQUE INDEX mpc_busy_key ON mpc_sessions(instance_id,key_ref) WHERE recovery_fence IS NULL AND state NOT IN ('COMPLETED','ABORTED') AND retirement_id IS NULL AND committed_creation IS NULL AND committed_refresh IS NULL AND (state!='UNKNOWN' OR (delivered_sign IS NULL AND closed_quota IS NULL AND peer_quota IS NULL));

CREATE UNIQUE INDEX worker_resource_holder ON worker_leases(instance_id,resource) WHERE token!='';

CREATE INDEX worker_due ON worker_leases(instance_id,next_ms);

CREATE INDEX outbox_destination_due ON event_outbox(instance_id,actor,destination,wallet_id,state,next_at,lease_until);

CREATE INDEX agent_binding_drafts_key ON agent_binding_drafts(instance_id,key_id);

CREATE INDEX inbox_delivery_page ON inbox_delivery_order(instance_id,wallet_id,delivery_id);

CREATE VIEW peer_certificate_records AS SELECT instance_id,pairing_id,version,record,proof,hash FROM peer_records WHERE kind='CERTIFICATE';
