// Package sqlite contains the SQLite storage adapter. It opens a protected local
// database, configures physical connections and applies embedded forward
// migrations.
package sqlite

import _ "modernc.org/sqlite"

const driverName = "sqlite"
