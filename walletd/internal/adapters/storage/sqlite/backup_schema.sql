-- Initial schema for a dedicated backup node. No signing tables are installed.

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
    node_role TEXT NOT NULL CHECK (node_role IN ('backup')),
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
    node_role TEXT NOT NULL CHECK(node_role IN ('backup')),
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

CREATE TABLE backup_writers(scope TEXT PRIMARY KEY, version INTEGER NOT NULL, grant BLOB NOT NULL, proof BLOB NOT NULL) STRICT;

CREATE TABLE backup_registry_history(scope TEXT NOT NULL,version INTEGER NOT NULL, record BLOB NOT NULL, PRIMARY KEY(scope,version)) STRICT;

CREATE TABLE backup_objects(slot TEXT PRIMARY KEY,package_id TEXT NOT NULL,scope TEXT NOT NULL,receipt BLOB NOT NULL, FOREIGN KEY(scope) REFERENCES backup_writers(scope)) STRICT;

CREATE TABLE backup_read_audit(device TEXT NOT NULL,nonce TEXT NOT NULL,scope TEXT NOT NULL,package_id TEXT NOT NULL,action TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(device,nonce)) STRICT;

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
