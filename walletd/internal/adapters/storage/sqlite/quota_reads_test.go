//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
)

// Count actual database/sql queries on a single test transaction, excluding
// connection setup and resets. No driver hook or trace is enabled in production.
type quotaReadCounter struct {
	driver.Connector
	versions, entries int
}

func (c *quotaReadCounter) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return quotaCountedConn{conn.(physicalConnection), c}, nil
}

type quotaCountedConn struct {
	physicalConnection
	counter *quotaReadCounter
}

func (c quotaCountedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case query == "PRAGMA user_version":
		c.counter.versions++
	case strings.Contains(query, "FROM main.quota_entries"):
		c.counter.entries++
	}
	return c.physicalConnection.QueryContext(ctx, query, args)
}

func TestQuotaSnapshotQueryCounts(t *testing.T) {
	ctx := context.Background()
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p, _ := reservedQuota(t, q, "count-reads")
	other := q.h.confirmed(t, evm.NativeTransfer, "count-other")
	_, err := q.service.Reserve(ctx, q.lease, other.Job.Ref)
	checkError(t, err, nil)

	count := &quotaReadCounter{Connector: q.h.f.s.connector}
	db := sql.OpenDB(count)
	defer db.Close()
	tx, err := db.Begin()
	checkError(t, err, nil)
	defer tx.Rollback()
	snap, err := readQuotaSnapshot(ctx, tx, quota.ScopeOf(p.Job.Ref))
	checkError(t, err, nil)
	if len(snap.Entries) != 2 || snap.Entries[0].Ref.RequestID >= snap.Entries[1].Ref.RequestID {
		t.Fatal("quota snapshot lost or reordered entries")
	}
	if count.versions != 0 || count.entries != 1 {
		t.Errorf("snapshot read schema %d times and entries %d times", count.versions, count.entries)
	}
}

func TestQuotaSnapshotChecksAllTablesInSchema(t *testing.T) {
	ctx := context.Background()
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	c := quotaCandidate(t, h, evm.NativeTransfer, "schema-read")
	seedQuotaEntry(t, h.f.s, c)
	tx, err := h.f.s.db.Begin()
	checkError(t, err, nil)
	defer tx.Rollback()
	exec := func(statement string) {
		t.Helper()
		_, err := tx.Exec(statement)
		checkError(t, err, nil)
	}
	read := func() error {
		snap, err := readQuotaSnapshot(ctx, tx, quota.ScopeOf(c.Ref))
		if err == nil && (len(snap.Entries) != 1 || snap.Entries[0].Ref != c.Ref) {
			t.Fatal("incorrect snapshot")
		}
		return err
	}
	// Simulate an ambiguous ID across tables, including an entry outside
	// the requested wallet. Keep all corrupt writes in the rolled-back tx.
	exec("SAVEPOINT duplicate")
	exec("INSERT INTO mpc_quota_entries SELECT * FROM quota_entries")
	checkError(t, read(), core.ErrStorageFailure)
	exec("UPDATE quota_entries SET wallet_id='other'")
	checkError(t, read(), core.ErrStorageFailure)
	exec("ROLLBACK TO duplicate")
	exec("SAVEPOINT noncanonical")
	exec("UPDATE quota_entries SET encoded=CAST(encoded || ' ' AS BLOB)")
	checkError(t, read(), core.ErrStorageFailure)
	exec("ROLLBACK TO noncanonical")
	exec("SAVEPOINT missing")
	exec("ALTER TABLE mpc_quota_entries RENAME TO hidden_mpc_entries")
	if read() == nil {
		t.Fatal("missing MPC ledger accepted")
	}
	exec("ROLLBACK TO missing")
	checkError(t, read(), nil)
	exec("ALTER TABLE quota_variant_entries RENAME TO hidden_variant_entries")
	if read() == nil {
		t.Fatal("missing variant ledger accepted")
	}
	exec("ROLLBACK TO missing")
	checkError(t, read(), nil)
}
