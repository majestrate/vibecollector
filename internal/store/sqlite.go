// Package store opens the SQLite database and applies schema migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	"github.com/pressly/goose/v3"

	_ "modernc.org/libc" // Keep the pinned libc version in the main module.
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

const (
	// poolConns is the open-connection limit Open sets and Vacuum restores.
	poolConns = 4
	// poolIdle is the idle-connection limit Open sets and Vacuum restores.
	poolIdle = 2
)

// DB is the opened pool. Writer, Sweeper, Query, and Vacuum use it.
// PutOAuthClient, DeleteOAuthClient, ListOAuthClients, and OAuthSecretOK are
// the credential directory. CreateClientProtocol, UpdateClientProtocol,
// DeleteClientProtocol, GetClientProtocol, ListClientProtocols, and the
// matching ClientService methods are that client's additive protocol and
// service rows. Callers do not run SQL on DB.
// SQL lives in the embedded sql/ files and is prepared at Open.
type DB struct {
	pool *sql.DB
	// stmts are the prepared statements Open loaded from sql/.
	stmts *stmts
	// stmtText maps each prepared statement to the SQL Open prepared.
	// A checked-out connection prepares that same text, because database/sql
	// cannot bind a pool statement to one Conn.
	stmtText map[*sql.Stmt]string
	// deferredSQL is statement text that names asn_fill. That temp table
	// exists only during ASN backfill, so Open does not prepare these.
	deferredSQL map[string]string
	// path is the database file Vacuum stats and the volume it checks.
	path string
	// shedRaw is set by Sweeper when the database volume is under 5 GiB free.
	// Writer skips raw flow inserts while it is set. Rollups still update.
	shedRaw atomic.Bool
	// rawRetention is the horizon Query uses for raw_available_from.
	// It is not exported. Callers pass it to Open through config.DB.
	rawRetention time.Duration
	// apiSecret is the 32-byte ChaCha20-Poly1305 key for REST cursors.
	// Open creates it once and reloads it on later opens.
	apiSecret []byte
	// gate keeps Vacuum from running beside another statement on this pool.
	gate sqlGate
	// maxOpen and maxIdle are the pool limits Vacuum restores.
	maxOpen int
	maxIdle int
}

// Open opens or creates the SQLite database at cfg.Path, runs migrations,
// prepares every statement in sql/, and sets the pool to 4 connections and 2
// idle connections. cfg.BusyTimeout is the lock wait placed on
// every connection as busy_timeout, in milliseconds. Every connection uses
// the DSN pragmas: journal_mode=WAL, that busy_timeout, synchronous=NORMAL,
// foreign_keys=ON, temp_store=MEMORY, cache_size=-64000,
// mmap_size=268435456, and wal_autocheckpoint=1000. A one-shot Exec after
// sql.Open would set those on only one connection of the pool. Open does
// not bind a socket.
//
// The result is a pool with goose migrations applied and statements prepared.
// A migration error is returned and that version is rolled back; the caller
// exits without serving. Any other error means cfg.Path is empty, the file
// could not be opened, a migration file could not be read, or a statement
// could not be prepared.
func Open(cfg config.DB) (*DB, error) {
	if cfg.Path == "" {
		return nil, errors.New("store: cfg.Path is empty")
	}
	pool, err := sql.Open("sqlite", dsn(cfg.Path, cfg.BusyTimeout))
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", cfg.Path, err)
	}
	pool.SetMaxOpenConns(poolConns)
	pool.SetMaxIdleConns(poolIdle)
	if err := applyMigrations(pool, migrationFS); err != nil {
		pool.Close()
		return nil, err
	}
	prepared, texts, deferred, err := prepareAll(pool)
	if err != nil {
		pool.Close()
		return nil, err
	}
	db := &DB{
		pool:         pool,
		stmts:        prepared,
		stmtText:     texts,
		deferredSQL:  deferred,
		path:         cfg.Path,
		rawRetention: cfg.RawRetention,
		maxOpen:      poolConns,
		maxIdle:      poolIdle,
	}
	// cond must point at this db.gate.mu. Copying the gate after this sets
	// the condition on a different mutex.
	db.gate.cond = sync.NewCond(&db.gate.mu)
	if err := db.ensureAPISecret(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// Close closes the prepared statements and the pool. Later calls on db fail.
// A nil DB is a no-op.
func (db *DB) Close() error {
	if db == nil || db.pool == nil {
		return nil
	}
	db.stmts.close()
	db.stmts = nil
	db.stmtText = nil
	db.deferredSQL = nil
	db.apiSecret = nil
	return db.pool.Close()
}

// Checkpoint runs wal_checkpoint(TRUNCATE) on the open pool. main calls it
// after the drain on shutdown. A nil error means SQLite accepted the
// checkpoint. A non-nil error is the SQLite error.
func (db *DB) Checkpoint() error {
	if db == nil || db.pool == nil || db.stmts == nil {
		return fmt.Errorf("%w: db", ErrNilDep)
	}
	var busy, logFrames, checkpointed int
	err := db.stmtQueryRow(context.Background(), db.stmts.walCheckpoint).Scan(&busy, &logFrames, &checkpointed)
	return err
}

// dsn puts pragmas in the URI so modernc.org/sqlite applies them on each new
// connection. A later Exec would hit only one connection of the pool.
func dsn(filePath string, busy time.Duration) string {
	return "file:" + uriPath(filePath) +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(" + strconv.FormatInt(busy.Milliseconds(), 10) + ")" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=temp_store(MEMORY)" +
		"&_pragma=cache_size(-64000)" +
		"&_pragma=mmap_size(268435456)" +
		"&_pragma=wal_autocheckpoint(1000)"
}

// uriPath percent-encodes characters that would end the SQLite URI path.
func uriPath(filePath string) string {
	return strings.NewReplacer(
		"%", "%25",
		"?", "%3F",
		"#", "%23",
		" ", "%20",
	).Replace(filePath)
}

// applyMigrations records any schema_migrations versions already present, then
// runs pending goose files from fsys. fsys holds migrations/*.sql at its root
// directory named migrations. A failed version is rolled back with that file.
// Each pending version is logged at info before it runs and again after it
// commits, then PRAGMA optimize is logged the same way.
func applyMigrations(pool *sql.DB, fsys fs.FS) error {
	if err := adoptLegacyMigrations(pool); err != nil {
		return err
	}
	sub, err := fs.Sub(fsys, "migrations")
	if err != nil {
		return fmt.Errorf("store: migrations: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, pool, sub, goose.WithLogger(goose.NopLogger()))
	if err != nil {
		return fmt.Errorf("store: migrations: %w", err)
	}
	if err := applyPending(provider, "store"); err != nil {
		return err
	}
	slog.Info("store optimize starting")
	start := time.Now()
	if _, err := pool.Exec(`PRAGMA optimize`); err != nil {
		return fmt.Errorf("store: optimize: %w", err)
	}
	slog.Info("store optimize finished", "duration", time.Since(start))
	return nil
}

// applyPending logs the current and target schema versions, then applies each
// pending goose file. The applying line is written before UpByOne so a long
// index build is visible while it runs. A failed version is returned as an
// error and is not logged as applied.
func applyPending(provider *goose.Provider, dbName string) error {
	ctx := context.Background()
	current, target, err := provider.GetVersions(ctx)
	if err != nil {
		return fmt.Errorf("%s: migrations: %w", dbName, err)
	}
	slog.Info(dbName+" migrations", "current", current, "target", target)
	for {
		next, err := nextPending(provider)
		if err != nil {
			return fmt.Errorf("%s: migrations: %w", dbName, err)
		}
		if next == nil {
			return nil
		}
		source := filepath.Base(next.Path)
		slog.Info(dbName+" migration applying", "version", next.Version, "source", source)
		result, err := provider.UpByOne(ctx)
		if err != nil {
			return fmt.Errorf("%s: migration: %w", dbName, err)
		}
		slog.Info(dbName+" migration applied", "version", result.Source.Version, "source", filepath.Base(result.Source.Path), "duration", result.Duration)
	}
}

// nextPending returns the lowest pending migration source, or nil when the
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

// adoptLegacyMigrations copies schema_migrations into goose_db_version when
// this file was created by the previous runner. Goose then skips those
// versions instead of applying 001 again.
func adoptLegacyMigrations(pool *sql.DB) error {
	gooseExists, err := tableExists(pool, "goose_db_version")
	if err != nil {
		return err
	}
	if gooseExists {
		return nil
	}
	legacyExists, err := tableExists(pool, "schema_migrations")
	if err != nil {
		return err
	}
	if !legacyExists {
		return nil
	}
	rows, err := pool.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("store: read schema_migrations: %w", err)
	}
	defer rows.Close()
	var versions []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			return fmt.Errorf("store: read schema_migrations: %w", err)
		}
		if version < 1 {
			return fmt.Errorf("store: schema_migrations version %d", version)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read schema_migrations: %w", err)
	}
	if len(versions) == 0 {
		return nil
	}
	tx, err := pool.Begin()
	if err != nil {
		return fmt.Errorf("store: adopt schema_migrations: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE goose_db_version (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		version_id INTEGER NOT NULL,
		is_applied INTEGER NOT NULL,
		tstamp TIMESTAMP DEFAULT (datetime('now'))
	)`); err != nil {
		return fmt.Errorf("store: adopt schema_migrations: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1)`); err != nil {
		return fmt.Errorf("store: adopt schema_migrations: %w", err)
	}
	for _, version := range versions {
		if _, err := tx.Exec(`INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, 1)`, version); err != nil {
			return fmt.Errorf("store: adopt schema_migrations: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: adopt schema_migrations: %w", err)
	}
	slog.Info("store migrations adopted schema_migrations", "versions", len(versions))
	return nil
}

func tableExists(pool *sql.DB, name string) (bool, error) {
	var n int
	if err := pool.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n); err != nil {
		return false, fmt.Errorf("store: look up %s: %w", name, err)
	}
	return n == 1, nil
}
