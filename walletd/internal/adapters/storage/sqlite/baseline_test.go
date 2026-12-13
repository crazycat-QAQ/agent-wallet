//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestBaselineRoleIsolationAndReopen(t *testing.T) {
	ctx := context.Background()
	for _, backup := range []bool{false, true} {
		open, wrong, name, tables := Open, OpenBackup, "0001_baseline.sql", 131
		if backup {
			open, wrong, name, tables = OpenBackup, Open, "0001_backup.sql", 22
		}
		t.Run(name, func(t *testing.T) {
			opts := storeOptions(t)
			var first string
			for round := 0; round < 2; round++ {
				s, err := open(ctx, opts)
				checkError(t, err, nil)
				t.Cleanup(func() { _ = s.Close(ctx) })
				checkError(t, s.Health(ctx), nil)
				var applied, integrity, filename string
				var count, foreign, entries int
				var checksum []byte
				checkError(t, s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity), nil)
				checkError(t, s.db.QueryRow("SELECT count(*) FROM pragma_foreign_key_check").Scan(&foreign), nil)
				checkError(t, s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name!='schema_migrations'").Scan(&count), nil)
				checkError(t, s.db.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&entries), nil)
				checkError(t, s.db.QueryRow("SELECT name, checksum, applied_at FROM schema_migrations WHERE version=1").Scan(&filename, &checksum, &applied), nil)
				if integrity != "ok" || foreign != 0 || count != tables || filename != name || entries != 1 {
					t.Fatalf("integrity=%s foreign violations=%d tables=%d first=%s history=%d", integrity, foreign, count, filename, entries)
				}
				if backup && (len(checksum) != sha256.Size || [sha256.Size]byte(checksum) != sha256.Sum256([]byte(backupSchema))) {
					t.Fatal("backup baseline checksum does not match the embedded SQL")
				}
				if round == 1 && first != applied {
					t.Fatal("baseline was reapplied")
				}
				first = applied
				checkError(t, s.Close(ctx), nil)
				if other, e := wrong(ctx, opts); !errors.Is(e, core.ErrMigrationHistory) {
					if other != nil {
						_ = other.Close(ctx)
					}
					t.Fatalf("wrong role returned %v", e)
				}
			}
		})
	}
}

func TestBaselineRejectsUnrelatedHistory(t *testing.T) {
	ctx := context.Background()
	for _, head := range []int{1, 9, 70} {
		opts := storeOptions(t)
		other := openCatalog(t, opts, testCatalog(t, migrationFiles(t)))
		if head != 1 {
			_, err := other.db.Exec(fmt.Sprintf("PRAGMA user_version=%d", head))
			checkError(t, err, nil)
		}
		checkError(t, other.Close(ctx), nil)
		want := core.ErrSchemaTooNew
		if head == 1 {
			want = core.ErrMigrationHistory
		}
		for _, open := range []func(context.Context, Options) (*Store, error){Open, OpenBackup} {
			s, err := open(ctx, opts)
			if s != nil {
				_ = s.Close(ctx)
				t.Fatalf("unexpected store for head %d", head)
			}
			checkError(t, err, want)
		}
	}
}
