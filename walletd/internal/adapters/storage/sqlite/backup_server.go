//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	modern "modernc.org/sqlite"
)

//go:embed backup_schema.sql
var backupSchema string

// Backup nodes keep a dedicated schema. A signer database must fail history validation.
func OpenBackup(ctx context.Context, opts Options) (*Store, error) {
	if err := checkMigrationSQL(backupSchema); err != nil {
		return nil, err
	}
	catalog := []migration{{1, "0001_backup.sql", backupSchema, sha256.Sum256([]byte(backupSchema))}}
	return openWithMigrations(ctx, opts, catalog, &modern.Driver{})
}

type BackupTables struct{ s *Store }

func (s *Store) BackupTables() BackupTables { return BackupTables{s} }
func (b BackupTables) Tx(ctx context.Context, fn func(storage.TxPorts) error) error {
	return b.s.WithinTransaction(storage.PeerAdmission(ctx), fn)
}
func (b BackupTables) Register(tx storage.TxPorts, g r.Register) error {
	t := tx.(*transactionPorts)
	return t.scope.use(tx.Context(), func(c context.Context, q *sql.Tx) error {
		raw, e := json.Marshal(g)
		if e != nil {
			return e
		}
		var version uint64
		var previous []byte
		e = q.QueryRowContext(c, "SELECT version,proof FROM backup_writers WHERE scope=?", g.Grant.Namespace.ID()).Scan(&version, &previous)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if version == g.Grant.Version {
			if string(previous) == string(raw) {
				return nil
			}
			return core.ErrIdempotencyConflict
		}
		if g.Grant.Version != version+1 {
			return core.ErrVersionConflict
		}
		packed, e := json.Marshal(g.Grant)
		if e != nil {
			return e
		}
		_, e = q.ExecContext(c, "INSERT INTO backup_writers VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET version=excluded.version,grant=excluded.grant,proof=excluded.proof", g.Grant.Namespace.ID(), g.Grant.Version, packed, raw)
		if e != nil {
			return e
		}
		_, e = q.ExecContext(c, "INSERT INTO backup_registry_history VALUES(?,?,?)", g.Grant.Namespace.ID(), g.Grant.Version, raw)
		return e
	})
}
func (b BackupTables) Writer(tx storage.TxPorts, n r.Namespace) (g r.Registration, e error) {
	e = tx.(*transactionPorts).scope.use(tx.Context(), func(c context.Context, q *sql.Tx) error {
		var raw, proof []byte
		var version uint64
		e := q.QueryRowContext(c, "SELECT grant,version,proof FROM backup_writers WHERE scope=?", n.ID()).Scan(&raw, &version, &proof)
		if e != nil {
			return rowError(e)
		}
		var signed r.Register
		if json.Unmarshal(raw, &g) != nil || json.Unmarshal(proof, &signed) != nil || !g.Valid() || g.Namespace != n || signed.Grant != g || g.Version != version {
			return core.ErrStorageFailure
		}
		var retained []byte
		e = q.QueryRowContext(c, "SELECT record FROM backup_registry_history WHERE scope=? AND version=(SELECT MAX(version) FROM backup_registry_history WHERE scope=?)", n.ID(), n.ID()).Scan(&retained)
		if e != nil || !bytes.Equal(retained, proof) {
			return core.ErrStorageFailure
		}
		m := signed.Proof.Message
		owner, e := getOwner(c, q, identity.OwnerCredentialRef{InstanceID: n.Server, CredentialVersion: identity.CredentialVersion(m.Header.CredentialVersion)})
		if e != nil {
			return e
		}
		if m.Header.KeyID != owner.Key.KeyID || m.Header.BodyHash != g.Digest() || m.Header.BodyType != "backup.register.v1" || m.Header.Environment != n.Environment || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: n.Server, WalletID: n.Wallet}) {
			return core.ErrScopeMismatch
		}
		codec, _ := cc.New()
		sig, _ := crypt.New(codec)
		if e = sig.VerifyOwnerCommand(c, owner.Key.PublicKey, signed.Proof); e != nil {
			return e
		}
		return nil
	})
	return
}
func (b BackupTables) Object(tx storage.TxPorts, o r.Object, add *r.Receipt) (v r.Receipt, e error) {
	e = tx.(*transactionPorts).scope.use(tx.Context(), func(c context.Context, q *sql.Tx) error {
		var raw []byte
		e := q.QueryRowContext(c, "SELECT receipt FROM backup_objects WHERE slot=?", o.Slot()).Scan(&raw)
		if errors.Is(e, sql.ErrNoRows) && add != nil {
			if add.Object != o {
				return core.ErrScopeMismatch
			}
			v = *add
			raw, e = json.Marshal(v)
			if e != nil {
				return e
			}
			_, e = q.ExecContext(c, "INSERT INTO backup_objects VALUES(?,?,?,?)", o.Slot(), o.Package, o.Namespace.ID(), raw)
			return e
		}
		if e != nil {
			return rowError(e)
		}
		if json.Unmarshal(raw, &v) != nil || v.Object != o {
			return core.ErrIdempotencyConflict
		}
		return nil
	})
	return
}
func (b BackupTables) ReadAudit(tx storage.TxPorts, a r.Access, k identity.SigningKeyID) error {
	return tx.(*transactionPorts).scope.use(tx.Context(), func(c context.Context, q *sql.Tx) error {
		_, e := q.ExecContext(c, "INSERT INTO backup_read_audit VALUES(?,?,?,?,?,unixepoch())", hex.EncodeToString(k[:]), a.Nonce, a.Namespace.ID(), a.Package, a.Action)
		if e != nil {
			return insertError(e)
		}
		return nil
	})
}
