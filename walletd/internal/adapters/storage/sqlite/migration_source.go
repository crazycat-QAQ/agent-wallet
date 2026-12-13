//go:build linux || darwin

package sqlite

import (
	"crypto/sha256"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type migration struct {
	version  int
	name     string
	sql      string
	checksum [32]byte
}

var migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z][a-z0-9_]*\.sql$`)

// fs.ReadDir sorts names. Numbering starts at 1, is contiguous and unique.
// Hash the exact embedded bytes, including comments/whitespace; never normalize.
func loadMigrations(source fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil || len(entries) == 0 || len(entries) > 9999 {
		return nil, domaincore.ErrMigrationSource
	}
	result := make([]migration, 0, len(entries))
	total := 0
	for i, entry := range entries {
		name := entry.Name()
		match := migrationName.FindStringSubmatch(name)
		if entry.IsDir() || len(name) > 128 || match == nil {
			return nil, domaincore.ErrMigrationSource
		}
		version, err := strconv.Atoi(match[1])
		if err != nil || version != i+1 {
			return nil, domaincore.ErrMigrationSource
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil, domaincore.ErrMigrationSource
		}
		data, err := fs.ReadFile(source, name)
		total += len(data)
		if err != nil || len(data) > 1<<20 || total > 8<<20 || !utf8.Valid(data) || strings.ContainsRune(string(data), '\x00') {
			return nil, domaincore.ErrMigrationSource
		}
		if err := checkMigrationSQL(string(data)); err != nil {
			return nil, err
		}
		result = append(result, migration{version, name, string(data), sha256.Sum256(data)})
	}
	return result, nil
}

// This is a conservative guard for REVIEWED embedded SQL, not a SQL parser or
// sandbox. SQLite parses the actual statements. Reject explicit transaction,
// cross-database, configuration and destructive commands until a separate reviewed
// maintenance workflow exists. Triggers/BEGIN blocks are intentionally unsupported.
// Quoted literals/identifiers and comments are skipped so their text is not code.
func checkMigrationSQL(sql string) error {
	first, meaningful := true, false
	for i := 0; i < len(sql); {
		ch := sql[i]
		if ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t' || ch == '\f' || ch == '\v' {
			i++
			continue
		}
		if strings.HasPrefix(sql[i:], "\ufeff") {
			i += 3
			continue
		}
		if i+1 < len(sql) && sql[i:i+2] == "--" {
			i += 2
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			continue
		}
		if i+1 < len(sql) && sql[i:i+2] == "/*" {
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return domaincore.ErrMigrationSource
			}
			i += end + 4
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' || ch == '[' {
			end := ch
			if ch == '[' {
				end = ']'
			}
			i++
			closed := false
			for i < len(sql) {
				if sql[i] == end {
					i++
					if end != ']' && i < len(sql) && sql[i] == end {
						i++
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return domaincore.ErrMigrationSource
			}
			first = false
			continue
		}
		if ch == ';' {
			first = true
			i++
			continue
		}
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '_' {
			start := i
			i++
			for i < len(sql) && (sql[i] >= 'a' && sql[i] <= 'z' || sql[i] >= 'A' && sql[i] <= 'Z' || sql[i] >= '0' && sql[i] <= '9' || sql[i] == '_') {
				i++
			}
			word := strings.ToUpper(sql[start:i])
			meaningful = true
			if word == "BEGIN" || word == "REPLACE" {
				return domaincore.ErrMigrationSource
			}
			if first {
				switch word {
				case "CREATE", "INSERT", "UPDATE", "SELECT":
				default:
					return domaincore.ErrMigrationSource
				}
			}
			first = false
			continue
		}
		first = false
		i++
	}
	if !meaningful {
		return domaincore.ErrMigrationSource
	}
	return nil
}
