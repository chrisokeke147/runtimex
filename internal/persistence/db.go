package persistence

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no cgo
)

// schema is applied idempotently at Open. It is intentionally plain SQL so the
// same statements (or near-identical ones) port to Postgres.
//
// Every stateful table carries a tenant column and a primary key that includes
// it, which is what makes tenant scoping a property of the storage rather than
// only of the queries above it.
const schema = `
CREATE TABLE IF NOT EXISTS tools (
    tenant       TEXT NOT NULL,
    name         TEXT NOT NULL,
    id           TEXT NOT NULL,
    source       TEXT NOT NULL,
    status       TEXT NOT NULL,
    manifest     TEXT NOT NULL,
    PRIMARY KEY (tenant, name)
);

CREATE TABLE IF NOT EXISTS grants (
    tenant     TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    tool_name  TEXT NOT NULL,
    operation  TEXT NOT NULL,
    PRIMARY KEY (tenant, agent_name, tool_name, operation)
);

CREATE TABLE IF NOT EXISTS api_keys (
    digest        TEXT PRIMARY KEY,
    class         TEXT NOT NULL,
    tenant        TEXT NOT NULL,
    agent_id      TEXT NOT NULL,
    agent_name    TEXT NOT NULL,
    agent_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subjects (
    tenant  TEXT NOT NULL,
    id      TEXT NOT NULL,
    type    TEXT NOT NULL,
    role    TEXT NOT NULL,
    contact TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant, id)
);

CREATE TABLE IF NOT EXISTS secrets (
    tenant    TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    secret    TEXT NOT NULL,
    PRIMARY KEY (tenant, tool_name)
);

CREATE TABLE IF NOT EXISTS approvals (
    tenant          TEXT NOT NULL,
    parameters_hash TEXT NOT NULL,
    PRIMARY KEY (tenant, parameters_hash)
);

CREATE TABLE IF NOT EXISTS pending_approvals (
    id              TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL,
    parameters_hash TEXT NOT NULL,
    channel         TEXT NOT NULL,
    approvers       TEXT NOT NULL,  -- JSON array
    summary         TEXT NOT NULL,
    subject         TEXT NOT NULL DEFAULT '',
    expires_at_ns   INTEGER NOT NULL  -- Unix nanoseconds, UTC; integer so range
                                      -- pruning orders correctly
);

CREATE TABLE IF NOT EXISTS approval_codes (
    request_id    TEXT PRIMARY KEY,
    code_mac      TEXT NOT NULL,     -- HMAC under a process-held key, never the code
    number        TEXT NOT NULL,
    expires_at_ns INTEGER NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS upstreams (
    tenant              TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    url                 TEXT NOT NULL,
    auth_header         TEXT NOT NULL DEFAULT '',
    auth_prefix         TEXT NOT NULL DEFAULT '',
    allow_insecure_http INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, tool_name)
);

CREATE TABLE IF NOT EXISTS admin_audit (
    seq       INTEGER PRIMARY KEY,   -- 1, 2, 3 ... no gaps
    at_ns     INTEGER NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    tenant    TEXT NOT NULL,
    target    TEXT NOT NULL,         -- identifiers only; never a secret or key
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_code_numbers (
    number     TEXT PRIMARY KEY,     -- latest request delivered to this number
    request_id TEXT NOT NULL
);
`

// DB is a persistence handle backing all four durable stores.
type DB struct {
	sql *sql.DB
}

// Open opens (or creates) a SQLite database at path and applies the schema.
//
// path may be a file, or ":memory:" for a throwaway database — though an
// in-memory SQLite DB is per-connection, so tests that want durability across
// "restarts" use a temp file.
func Open(path string) (*DB, error) {
	// A single connection avoids SQLite's cross-connection locking surprises
	// and is more than enough for a single-node data plane; a Postgres backend
	// would raise this. Busy timeout keeps concurrent writers from erroring on
	// a momentary lock.
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)", path)
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("persistence: cannot open %s: %w", path, err)
	}
	sqldb.SetMaxOpenConns(1)
	if err := sqldb.Ping(); err != nil {
		return nil, fmt.Errorf("persistence: cannot reach %s: %w", path, err)
	}
	if _, err := sqldb.Exec(schema); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("persistence: cannot apply schema: %w", err)
	}
	if err := migrate(sqldb); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	return &DB{sql: sqldb}, nil
}

// migrations are additive columns introduced after a table first shipped.
// CREATE TABLE IF NOT EXISTS leaves an existing table untouched, so a database
// created by an earlier build would otherwise lack them. Each is applied only
// when missing, which makes Open idempotent across upgrades.
var migrations = []struct{ table, column, decl string }{
	{"subjects", "contact", "TEXT NOT NULL DEFAULT ''"},
	{"pending_approvals", "subject", "TEXT NOT NULL DEFAULT ''"},
}

func migrate(db *sql.DB) error {
	for _, m := range migrations {
		var n int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, m.table, m.column,
		).Scan(&n); err != nil {
			return fmt.Errorf("persistence: cannot inspect %s: %w", m.table, err)
		}
		if n > 0 {
			continue
		}
		// Identifiers come from the constant list above, never from input.
		stmt := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, m.table, m.column, m.decl)
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("persistence: cannot migrate %s.%s: %w", m.table, m.column, err)
		}
	}
	return nil
}

// Close releases the database handle.
func (d *DB) Close() error { return d.sql.Close() }
