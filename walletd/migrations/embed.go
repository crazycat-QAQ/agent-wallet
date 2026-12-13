// Package migrations embeds the release's trusted SQLite migration scripts.
package migrations

import (
	"embed"
	"io/fs"
)

//go:embed *.sql
var scripts embed.FS

// Files is read-only. Runtime options cannot substitute a directory or SQL body.
func Files() fs.FS { return scripts }
