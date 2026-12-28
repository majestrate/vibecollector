package store

import (
	"bytes"
	"context"
	"database/sql"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	_ "modernc.org/sqlite"
)

func TestOpenAppliesMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(config.DB{Path: path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })

	if got := db.pool.Stats().MaxOpenConnections; got != 4 {
		t.Fatalf("MaxOpenConnections = %d, want 4", got)
	}
	assertGooseVersions(t, db.pool, 1, 2, 3, 4, 5, 6, 7, 8)
	if objectExists(t, db, "table", "schema_migrations") {
		t.Fatal("new database created schema_migrations")
	}

	for _, table := range []string{
		"goose_db_version",
		"flows",
		"exporters",
		"traffic_1m",
		"asn_1m",
		"asn_names",
		"talker_1m",
		"rep_1m",
		"geo_country_5m",
		"geo_path_5m",
		"geo_path_other_5m",
		"oauth_client",
		"client_protocol",
		"client_service",
		"api_secret",
	} {
		if !objectExists(t, db, "table", table) {
			t.Errorf("missing table %s", table)
		}
	}
	for _, index := range []string{
		"idx_flows_start",
		"idx_flows_src_keyset",
		"idx_flows_dst_keyset",
		"idx_flows_exporter_keyset",
		"idx_flows_proto_keyset",
		"idx_flows_src_port_keyset",
		"idx_flows_dst_port_keyset",
		"idx_flows_src_country_keyset",
		"idx_flows_dst_country_keyset",
		"idx_flows_src_city_keyset",
		"idx_flows_dst_city_keyset",
		"idx_flows_src_asn_keyset",
		"idx_flows_dst_asn_keyset",
		"idx_flows_bgp_src_as_keyset",
		"idx_flows_bgp_dst_as_keyset",
		"idx_flows_src_rep",
		"idx_flows_dst_rep",
		"idx_flows_src_region",
		"idx_flows_dst_region",
		"idx_flows_sampled",
	} {
		if !objectExists(t, db, "index", index) {
			t.Errorf("missing index %s", index)
		}
	}
	assertColumns(t, db, "flows", "flow_direction", "octet_semantics", "clock_clamped")
	assertColumns(t, db, "geo_path_5m", "src_region", "dst_region")

	if err := db.Checkpoint(); err != nil {
		t.Fatal(err)
	}
}

func TestReopenDoesNotReapply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reopen.db")
	cfg := config.DB{Path: path, BusyTimeout: 5 * time.Second}
	db, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	appliedAt := gooseStamp(t, db.pool, 1)
	if err := db.pool.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })

	again := gooseStamp(t, db.pool, 1)
	if again != appliedAt {
		t.Fatalf("migration reapplied: tstamp %q then %q", appliedAt, again)
	}
	assertGooseVersions(t, db.pool, 1, 2, 3, 4, 5, 6, 7, 8)
}

func TestOpenLogsMigrationStages(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	path := filepath.Join(t.TempDir(), "logs.db")
	cfg := config.DB{Path: path, BusyTimeout: 5 * time.Second}
	db, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		`"msg":"store migrations"`,
		`"msg":"store migration applying"`,
		`"source":"001_init.sql"`,
		`"source":"004_read_indexes.sql"`,
		`"source":"005_api_secret.sql"`,
		`"source":"006_geo_city_indexes.sql"`,
		`"source":"007_read_perf_indexes.sql"`,
		`"source":"008_drop_redundant_flow_indexes.sql"`,
		`"msg":"store migration applied"`,
		`"msg":"store optimize starting"`,
		`"msg":"store optimize finished"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in logs:\n%s", want, got)
		}
	}

	buf.Reset()
	db, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })
	got = buf.String()
	if !strings.Contains(got, `"msg":"store migrations"`) || !strings.Contains(got, `"current":8`) || !strings.Contains(got, `"target":8`) {
		t.Fatalf("reopen logs:\n%s", got)
	}
	if strings.Contains(got, `"msg":"store migration applying"`) {
		t.Fatalf("reopen applied a migration:\n%s", got)
	}
	if !strings.Contains(got, `"msg":"store optimize starting"`) || !strings.Contains(got, `"msg":"store optimize finished"`) {
		t.Fatalf("reopen optimize logs:\n%s", got)
	}
}

func TestFailedMigrationLeavesPriorVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fail.db")
	cfg := config.DB{Path: path, BusyTimeout: 5 * time.Second}
	db, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// In memory, not the next NNN_*.sql file. A broken migration committed to the
	// tree would make the next open refuse to start.
	fsys := migrationMap(t)
	fsys["migrations/009_bad.sql"] = &fstest.MapFile{Data: []byte(`-- +goose Up
CREATE TABLE should_roll_back (id INTEGER PRIMARY KEY);
INSERT INTO should_roll_back (id) VALUES (1);
NOT VALID SQL;

-- +goose Down
-- Forward-only. Restore a backup taken before this version.
`)}
	err = applyMigrations(db.pool, fsys)
	if err == nil {
		t.Fatal("expected migration error")
	}
	assertGooseVersions(t, db.pool, 1, 2, 3, 4, 5, 6, 7, 8)
	var version9 int
	if err := db.pool.QueryRow(`SELECT count(*) FROM goose_db_version WHERE version_id = 9 AND is_applied = 1`).Scan(&version9); err != nil {
		t.Fatal(err)
	}
	if version9 != 0 {
		t.Fatalf("version 9 recorded %d times", version9)
	}
	if objectExists(t, db, "table", "should_roll_back") {
		t.Fatal("failed migration left should_roll_back")
	}
	if err := db.pool.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })
	assertGooseVersions(t, db.pool, 1, 2, 3, 4, 5, 6, 7, 8)
	if objectExists(t, db, "table", "should_roll_back") {
		t.Fatal("rolled-back table reappeared")
	}
}

func TestOpenAdoptsLegacySchemaMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	pool, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(`CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TEXT NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"migrations/001_init.sql",
		"migrations/002_oauth_clients.sql",
		"migrations/003_client_netdb.sql",
	} {
		body, err := migrationFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, row := range []struct {
		version int
		name    string
	}{
		{1, "001_init.sql"},
		{2, "002_oauth_clients.sql"},
		{3, "003_client_netdb.sql"},
	} {
		if _, err := pool.Exec(
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			row.version, row.name, "2026-01-01T00:00:00Z",
		); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(config.DB{Path: path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })
	assertGooseVersions(t, db.pool, 1, 2, 3, 4, 5, 6, 7, 8)
	if !objectExists(t, db, "table", "flows") {
		t.Fatal("legacy flows table missing")
	}
	if !objectExists(t, db, "table", "schema_migrations") {
		t.Fatal("legacy schema_migrations table missing")
	}
}

func TestSecondPooledConnectionPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pragma.db")
	const busy = 2500 * time.Millisecond
	db, err := Open(config.DB{Path: path, BusyTimeout: busy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.pool.Close() })

	ctx := context.Background()
	first, err := db.pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	// Hold the first connection so the next checkout is a different one.
	second, err := db.pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { second.Close() })

	var syncMode, busyMS int
	if err := second.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if syncMode != 1 {
		t.Fatalf("synchronous = %d, want 1 (NORMAL)", syncMode)
	}
	if err := second.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyMS); err != nil {
		t.Fatal(err)
	}
	if busyMS == 0 {
		t.Fatal("busy_timeout is 0")
	}
	if busyMS != int(busy.Milliseconds()) {
		t.Fatalf("busy_timeout = %d, want %d", busyMS, busy.Milliseconds())
	}
	var tempStore, cacheSize, walAuto int
	if err := second.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&tempStore); err != nil {
		t.Fatal(err)
	}
	if tempStore != 1 {
		t.Fatalf("temp_store = %d, want 1 (FILE)", tempStore)
	}
	if err := second.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil {
		t.Fatal(err)
	}
	if cacheSize != -16000 {
		t.Fatalf("cache_size = %d, want -16000", cacheSize)
	}
	if err := second.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&walAuto); err != nil {
		t.Fatal(err)
	}
	if walAuto != 1000 {
		t.Fatalf("wal_autocheckpoint = %d, want 1000", walAuto)
	}
	if db.maxIdle != 1 {
		t.Fatalf("maxIdle = %d, want 1", db.maxIdle)
	}
}

func TestMigration008DropsRedundantFlowIndexes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "indexes.db")
	db, err := Open(config.DB{Path: path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dropped := []string{
		"idx_flows_src",
		"idx_flows_dst",
		"idx_flows_exporter",
		"idx_flows_proto",
		"idx_flows_src_port",
		"idx_flows_dst_port",
		"idx_flows_src_country",
		"idx_flows_dst_country",
		"idx_flows_src_city",
		"idx_flows_dst_city",
		"idx_flows_src_asn",
		"idx_flows_dst_asn",
		"idx_flows_bgp_src_as",
		"idx_flows_bgp_dst_as",
	}
	for _, idx := range dropped {
		if objectExists(t, db, "index", idx) {
			t.Errorf("redundant index %s still exists after migration 008", idx)
		}
	}

	kept := []string{
		"idx_flows_start",
		"idx_flows_src_keyset",
		"idx_flows_dst_keyset",
		"idx_flows_exporter_keyset",
		"idx_flows_proto_keyset",
		"idx_flows_src_port_keyset",
		"idx_flows_dst_port_keyset",
		"idx_flows_src_country_keyset",
		"idx_flows_dst_country_keyset",
		"idx_flows_src_city_keyset",
		"idx_flows_dst_city_keyset",
		"idx_flows_src_asn_keyset",
		"idx_flows_dst_asn_keyset",
		"idx_flows_bgp_src_as_keyset",
		"idx_flows_bgp_dst_as_keyset",
		"idx_flows_src_rep",
		"idx_flows_dst_rep",
		"idx_flows_src_region",
		"idx_flows_dst_region",
		"idx_flows_sampled",
	}
	for _, idx := range kept {
		if !objectExists(t, db, "index", idx) {
			t.Errorf("required index %s missing after migration 008", idx)
		}
	}
}

func migrationMap(t *testing.T) fstest.MapFS {
	t.Helper()
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	out := fstest.MapFS{}
	for _, name := range names {
		body, err := migrationFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: body}
	}
	return out
}

func assertGooseVersions(t *testing.T, pool *sql.DB, versions ...int64) {
	t.Helper()
	rows, err := pool.Query(`SELECT version_id FROM goose_db_version WHERE is_applied = 1 AND version_id > 0 ORDER BY version_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			t.Fatal(err)
		}
		got = append(got, version)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(versions) {
		t.Fatalf("goose versions %v, want %v", got, versions)
	}
	for i := range versions {
		if got[i] != versions[i] {
			t.Fatalf("goose versions %v, want %v", got, versions)
		}
	}
}

func gooseStamp(t *testing.T, pool *sql.DB, version int64) string {
	t.Helper()
	var stamp string
	if err := pool.QueryRow(
		`SELECT tstamp FROM goose_db_version WHERE version_id = ? AND is_applied = 1 ORDER BY id DESC LIMIT 1`,
		version,
	).Scan(&stamp); err != nil {
		t.Fatal(err)
	}
	return stamp
}

func objectExists(t *testing.T, db *DB, kind, name string) bool {
	t.Helper()
	var n int
	err := db.pool.QueryRow(
		`SELECT count(*) FROM sqlite_master WHERE type = ? AND name = ?`,
		kind, name,
	).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func assertColumns(t *testing.T, db *DB, table string, cols ...string) {
	t.Helper()
	switch table {
	case "flows", "geo_path_5m":
	default:
		t.Fatalf("unexpected table %s", table)
	}
	for _, col := range cols {
		var n int
		err := db.pool.QueryRow(
			`SELECT count(*) FROM pragma_table_info('`+table+`') WHERE name = ?`,
			col,
		).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%s.%s missing", table, col)
		}
	}
}
