package dnshist

import (
	"bytes"
	"context"
	"log/slog"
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

func TestVacuumLogsProgress(t *testing.T) {
	db := openVacuumDNS(t)
	prevPoll := vacuumProgressInterval
	prevEvery := vacuumProgressEvery
	vacuumProgressInterval = 10 * time.Millisecond
	vacuumProgressEvery = 30 * time.Millisecond
	t.Cleanup(func() {
		vacuumProgressInterval = prevPoll
		vacuumProgressEvery = prevEvery
	})

	prevExec := vacuumExec
	vacuumExec = func(ctx context.Context, db *DB) error {
		time.Sleep(80 * time.Millisecond)
		_, err := db.pool.ExecContext(ctx, "VACUUM")
		return err
	}
	t.Cleanup(func() { vacuumExec = prevExec })

	var buf syncBuf
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if err := db.Vacuum(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		`"msg":"dns vacuum starting"`,
		`"msg":"dns vacuum progress"`,
		`"phase":"copying"`,
		`"msg":"dns vacuum finished"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in logs:\n%s", want, got)
		}
	}
	progressAt := strings.Index(got, `"msg":"dns vacuum progress"`)
	finishedAt := strings.Index(got, `"msg":"dns vacuum finished"`)
	if progressAt < 0 || finishedAt < 0 || progressAt > finishedAt {
		t.Fatalf("progress after finished:\n%s", got)
	}
}
