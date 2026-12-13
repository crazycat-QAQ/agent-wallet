# SQLite baseline

Each Local (A) and Policy (B) node has its **own database**. Both start from [0001_baseline.sql](0001_baseline.sql). The optional backup node (S) uses a [separate schema](../internal/adapters/storage/sqlite/backup_schema.sql) with its own role and history. The Agent and Owner clients initialize their own stores.

## First startup

Give each node an empty data directory. Start through the [deployment wizard](../../docs/getting-started.md) or the daemon. Opening a new store applies the embedded schema in a transaction and records the migration name, SHA-256 and timestamp. The database starts at `user_version = 1`. Running the SQL manually bypasses the history record.

The signer baseline contains 131 application tables, 33 explicit indexes and a view. S has 22 application tables and 11 explicit indexes. These counts exclude the migration history, SQLite's sequence table and automatic indexes. The nodes keep independent data even when they share one host.

## Reopening and recovery

Opening a store verifies its migration history and checksums. A signer cannot use a backup store. An untracked database, a mismatched script or a newer version fails closed. Keep the original files intact on a mismatch. Do not edit `user_version`, delete the history, or point a fresh node at a pre-release database.

Restarting a node with its own current volume is supported. Migrating older development databases is outside this release. See [backup and recovery](../../docs/recovery.md) for what must be kept with the encrypted wallet data.

## Development

Treat an applied baseline as immutable. Future signer migrations append consecutively numbered scripts. Review the [loader](../internal/adapters/storage/sqlite/migration_source.go), [transaction boundaries](../internal/adapters/storage/sqlite/migrations.go) and backup role separately.

Run from `walletd/`.

```sh
go test -count=1 ./internal/adapters/storage/sqlite
```

Tests exercise opening twice, role isolation, wrong checksums and versions, foreign keys, rollback and data continuity after a restart.
