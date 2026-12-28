package utils

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
