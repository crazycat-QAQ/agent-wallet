package sqlite

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// Exercise the actual driver, including when CGO_ENABLED=0. This is a dependency
// compatibility check, not acceptance of persistent storage or its security setup.
func TestDriverCompatibility(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := sql.Open(driverName, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	db.SetMaxOpenConns(1)
	var version string
	var value int
	if err := db.QueryRowContext(ctx, "SELECT sqlite_version(), ? + ?", 2, 3).Scan(&version, &value); err != nil {
		t.Fatal(err)
	}
	// Upgrade this assertion together with the approved driver/version inventory.
	if version != "3.53.4" || value != 5 {
		t.Fatalf("unexpected SQLite compatibility result: version=%s value=%d", version, value)
	}
}
