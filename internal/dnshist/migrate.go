package dnshist

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// applyMigrations records a pre-goose DNS file as version 1, then runs pending
// goose files. A file that already has capture_session and no goose table was
// created by the previous CREATE IF NOT EXISTS schema.
func applyMigrations(pool *sql.DB) error {
	if err := adoptLegacySchema(pool); err != nil {
		return err
	}
	sub, err := fs.Sub(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("dnshist: migrations: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, pool, sub, goose.WithLogger(goose.NopLogger()))
	if err != nil {
		return fmt.Errorf("dnshist: migrations: %w", err)
	}
	if _, err := provider.Up(context.Background()); err != nil {
		return fmt.Errorf("dnshist: migration: %w", err)
	}
	if _, err := pool.Exec(`PRAGMA optimize`); err != nil {
		return fmt.Errorf("dnshist: optimize: %w", err)
	}
	return nil
}

func adoptLegacySchema(pool *sql.DB) error {
	gooseExists, err := tableExists(pool, "goose_db_version")
	if err != nil {
		return err
	}
	if gooseExists {
		return nil
	}
	legacyExists, err := tableExists(pool, "capture_session")
	if err != nil {
		return err
	}
	if !legacyExists {
		return nil
	}
	tx, err := pool.Begin()
	if err != nil {
		return fmt.Errorf("dnshist: adopt schema: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE goose_db_version (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		version_id INTEGER NOT NULL,
		is_applied INTEGER NOT NULL,
		tstamp TIMESTAMP DEFAULT (datetime('now'))
	)`); err != nil {
		return fmt.Errorf("dnshist: adopt schema: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1)`); err != nil {
		return fmt.Errorf("dnshist: adopt schema: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("dnshist: adopt schema: %w", err)
	}
	return nil
}

func tableExists(pool *sql.DB, name string) (bool, error) {
	var n int
	if err := pool.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n); err != nil {
		return false, fmt.Errorf("dnshist: look up %s: %w", name, err)
	}
	return n == 1, nil
}
