package utils

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestVacuumPhase(t *testing.T) {
	began := VacuumSnap{DBBytes: 1000, WALBytes: 40}
	cases := []struct {
		now  VacuumSnap
		want string
	}{
		{VacuumSnap{DBBytes: 1000, WALBytes: 40}, "copying"},
		{VacuumSnap{DBBytes: 1000, WALBytes: 80}, "writing"},
		{VacuumSnap{DBBytes: 400, WALBytes: 80}, "shrinking"},
		{VacuumSnap{DBBytes: 400, WALBytes: 40}, "shrinking"},
	}
	for _, tc := range cases {
		if got := VacuumPhase(began, tc.now); got != tc.want {
			t.Fatalf("phase %s, want %s for %+v", got, tc.want, tc.now)
		}
	}
}

func TestProcessRSS(t *testing.T) {
	rss, err := ProcessRSS()
	if err != nil {
		t.Skip(err)
	}
	if rss == 0 {
		t.Fatal("rss 0")
	}
}

func TestStartVacuumProgressPhaseChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	if err := os.WriteFile(path, bytes.Repeat([]byte("d"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", bytes.Repeat([]byte("w"), 40), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf syncBuf
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	stop := StartVacuumProgress(path, "sqlite vacuum progress", time.Now(), 10*time.Millisecond, time.Second)
	defer stop()
	time.Sleep(40 * time.Millisecond)
	if strings.Contains(buf.String(), `"msg":"sqlite vacuum progress"`) {
		t.Fatalf("heartbeat before phase change:\n%s", buf.String())
	}
	if err := os.WriteFile(path+"-wal", bytes.Repeat([]byte("w"), 80), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), `"phase":"writing"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing writing phase:\n%s", buf.String())
}

func TestSQLGateShareContextCancelsDuringLock(t *testing.T) {
	var g SQLGate
	g.Init()
	if err := g.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer g.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := g.ShareContext(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded while locked, got %v", err)
	}
}

func TestVacuumSkipsBelowMinFreeRatio(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ratio.db")
	pool, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT)`); err != nil {
		t.Fatal(err)
	}

	var gate SQLGate
	gate.Init()

	var buf syncBuf
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var ran atomic.Int32
	req := VacuumRequest{
		Path:         path,
		Pool:         pool,
		Gate:         &gate,
		MaxOpen:      4,
		MaxIdle:      1,
		Name:         "test",
		ErrPrefix:    "test",
		MinFreeRatio: 0.10,
		Exec: func(ctx context.Context) error {
			ran.Add(1)
			_, err := pool.ExecContext(ctx, "VACUUM")
			return err
		},
	}

	// Clean DB has 0 freelist pages and must be skipped.
	if err := Vacuum(context.Background(), req); err != nil {
		t.Fatalf("clean vacuum: %v", err)
	}
	if ran.Load() != 0 {
		t.Fatalf("expected clean DB vacuum to skip, ran %d times", ran.Load())
	}
	if !strings.Contains(buf.String(), `"msg":"test vacuum skipped"`) {
		t.Fatalf("expected skip log, got:\n%s", buf.String())
	}

	// Populate and delete enough rows to push freelist ratio well above 10%.
	for i := 1; i <= 200; i++ {
		if _, err := pool.Exec(`INSERT INTO items (id, body) VALUES (?, ?)`, i, strings.Repeat("x", 500)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(`DELETE FROM items WHERE id > 1`); err != nil {
		t.Fatal(err)
	}
	var b, l, c int
	if err := pool.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&b, &l, &c); err != nil {
		t.Fatal(err)
	}

	if err := Vacuum(context.Background(), req); err != nil {
		t.Fatalf("fragmented vacuum: %v", err)
	}
	if ran.Load() != 1 {
		t.Fatalf("expected fragmented DB vacuum to run once, ran %d times", ran.Load())
	}
}
