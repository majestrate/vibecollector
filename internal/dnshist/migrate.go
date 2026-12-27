package dnshist

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// applyMigrations records a pre-goose DNS file as version 1, then runs pending
// goose files. A file that already has capture_session and no goose table was
// created by the previous CREATE IF NOT EXISTS schema.
// Each pending version is logged at info before it runs and again after it
// commits, then PRAGMA optimize is logged the same way.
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
	if err := applyPending(provider); err != nil {
		return err
	}
	slog.Info("dns optimize starting")
	start := time.Now()
	if _, err := pool.Exec(`PRAGMA optimize`); err != nil {
		return fmt.Errorf("dnshist: optimize: %w", err)
	}
	slog.Info("dns optimize finished", "duration", time.Since(start))
	return nil
}

// applyPending logs the current and target DNS schema versions, then applies
// each pending goose file. The applying line is written before UpByOne so a
// long index build is visible while it runs. A failed version is returned as
// an error and is not logged as applied.
func applyPending(provider *goose.Provider) error {
	ctx := context.Background()
	current, target, err := provider.GetVersions(ctx)
	if err != nil {
		return fmt.Errorf("dnshist: migrations: %w", err)
	}
	slog.Info("dns migrations", "current", current, "target", target)
	for {
		next, err := nextPending(provider)
		if err != nil {
			return fmt.Errorf("dnshist: migrations: %w", err)
		}
		if next == nil {
			return nil
		}
		source := filepath.Base(next.Path)
		slog.Info("dns migration applying", "version", next.Version, "source", source)
		result, err := provider.UpByOne(ctx)
		if err != nil {
			return fmt.Errorf("dnshist: migration: %w", err)
		}
		slog.Info("dns migration applied", "version", result.Source.Version, "source", filepath.Base(result.Source.Path), "duration", result.Duration)
	}
}

// nextPending returns the lowest pending DNS migration source, or nil when the
// database is already at the target version.
func nextPending(provider *goose.Provider) (*goose.Source, error) {
	status, err := provider.Status(context.Background())
	if err != nil {
		return nil, err
	}
	for _, item := range status {
		if item.State == goose.StatePending {
			return item.Source, nil
		}
	}
	return nil, nil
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
	slog.Info("dns migrations adopted legacy schema")
	return nil
}

func tableExists(pool *sql.DB, name string) (bool, error) {
	var n int
	if err := pool.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n); err != nil {
		return false, fmt.Errorf("dnshist: look up %s: %w", name, err)
	}
	return n == 1, nil
}
