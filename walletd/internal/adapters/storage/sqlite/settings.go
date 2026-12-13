//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"io"
	modernsqlite "modernc.org/sqlite"
	"strconv"
)

type pragmaSetting struct {
	name, value string
	expected    driver.Value
}

// Only these application-owned statements can configure a connection. busyMS is
// a validated integer, never a caller-supplied SQL fragment.
func connectionSettings(busyMS int64) []pragmaSetting {
	return []pragmaSetting{
		{"busy_timeout", strconv.FormatInt(busyMS, 10), busyMS},
		// Restrict schema behavior before any statement that may read schema or
		// change the journal. Set FULL after WAL so mode defaults cannot weaken it.
		{"trusted_schema", "OFF", int64(0)},
		{"writable_schema", "OFF", int64(0)},
		{"secure_delete", "ON", int64(1)},
		{"foreign_keys", "ON", int64(1)},
		{"read_uncommitted", "OFF", int64(0)},
		{"temp_store", "MEMORY", int64(2)},
		{"journal_mode", "WAL", "wal"},
		{"synchronous", "FULL", int64(2)},
	}
}

func configureConnection(ctx context.Context, c physicalConnection, busyMS int64) error {
	for _, s := range connectionSettings(busyMS) {
		if _, err := c.ExecContext(ctx, "PRAGMA "+s.name+" = "+s.value, nil); err != nil {
			return err
		}
	}
	return verifySettings(ctx, c, busyMS)
}

func verifySettings(ctx context.Context, c physicalConnection, busyMS int64) error {
	for _, s := range connectionSettings(busyMS) {
		if err := verifyPragma(ctx, c, s); err != nil {
			return err
		}
	}
	return verifyNoExtensions(ctx, c)
}

func verifyNoExtensions(ctx context.Context, c driver.QueryerContext) error {
	// Do not enable dynamic loading. The pinned engine disables it by default;
	// prove the SQL entry point remains disabled using NULL (never a library path).
	// NULL cannot load code even if a future driver accidentally enables loading.
	_, err := scalar(ctx, c, "SELECT load_extension(NULL)")
	var se *modernsqlite.Error
	if !errors.As(err, &se) || se.Code() != 1 || se.Error() != "SQL logic error: not authorized (1)" {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return domaincore.ErrStorageConfiguration
	}
	return nil
}

func verifyPragma(ctx context.Context, c driver.QueryerContext, s pragmaSetting) error {
	value, err := scalar(ctx, c, "PRAGMA "+s.name)
	if err != nil {
		return err
	}
	// Compare only the expected scalar types; never compare a potentially
	// uncomparable driver.Value such as []byte directly through an interface.
	switch expected := s.expected.(type) {
	case string:
		if got, ok := value.(string); ok && got == expected {
			return nil
		}
	case int64:
		if got, ok := value.(int64); ok && got == expected {
			return nil
		}
	}
	return domaincore.ErrStorageConfiguration
}

func scalar(ctx context.Context, c driver.QueryerContext, query string) (value driver.Value, err error) {
	rows, err := c.QueryContext(ctx, query, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()
	if len(rows.Columns()) != 1 {
		return nil, domaincore.ErrStorageConfiguration
	}
	values := make([]driver.Value, 1)
	if err := rows.Next(values); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, domaincore.ErrStorageConfiguration
		}
		return nil, err
	}
	value = values[0]
	if err := rows.Next(make([]driver.Value, 1)); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, domaincore.ErrStorageConfiguration
	}
	return value, nil
}
