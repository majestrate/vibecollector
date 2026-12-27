package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
)

func openVacuumDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(config.DB{
		Path:        filepath.Join(t.TempDir(), "v.db"),
		BusyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func dirtyFreelist(t *testing.T, db *DB) {
	t.Helper()
	for i := 1; i <= 200; i++ {
		if _, err := db.pool.Exec(
			`INSERT INTO asn_names (asn, name, updated_ms) VALUES (?, ?, 1)`,
			i, strings.Repeat("n", 400),
		); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.pool.Exec(`DELETE FROM asn_names WHERE asn != 1`); err != nil {
		t.Fatal(err)
	}
	var busy, logFrames, checkpointed int
	if err := db.pool.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		t.Fatal(err)
	}
	var free int
	if err := db.pool.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free == 0 {
		t.Fatal("freelist empty")
	}
}

func TestVacuumReclaimsFreelist(t *testing.T) {
	db := openVacuumDB(t)
	dirtyFreelist(t, db)
	if err := db.Vacuum(context.Background()); err != nil {
		t.Fatal(err)
	}
	var free int
	if err := db.pool.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != 0 {
		t.Fatal(free)
	}
	var name string
	if err := db.pool.QueryRow(`SELECT name FROM asn_names WHERE asn = 1`).Scan(&name); err != nil || name != strings.Repeat("n", 400) {
		t.Fatal(err, name)
	}
	if got := db.pool.Stats().MaxOpenConnections; got != poolConns {
		t.Fatal(got)
	}
}

func TestVacuumRejectsNilAndCanceled(t *testing.T) {
	if err := (*DB)(nil).Vacuum(context.Background()); !errors.Is(err, ErrNilDep) {
		t.Fatal(err)
	}
	db := openVacuumDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.Vacuum(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestVacuumWaitsForSharedSQL(t *testing.T) {
	db := openVacuumDB(t)
	release := db.gate.share()
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := db.Vacuum(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestVacuumNeedsFreeSpace(t *testing.T) {
	db := openVacuumDB(t)
	dirtyFreelist(t, db)
	prev := freeBytes
	t.Cleanup(func() { freeBytes = prev })
	freeBytes = func(string) (uint64, error) { return 0, nil }
	err := db.Vacuum(context.Background())
	if err == nil || !strings.Contains(err.Error(), "bytes free") {
		t.Fatal(err)
	}
	var name string
	if err := db.pool.QueryRow(`SELECT name FROM asn_names WHERE asn = 1`).Scan(&name); err != nil || name == "" {
		t.Fatal(err, name)
	}
}

func TestNewVacuumerRejectsNil(t *testing.T) {
	if _, err := NewVacuumer(nil, config.DB{}); !errors.Is(err, ErrNilDep) {
		t.Fatal(err)
	}
}

func TestVacuumerInterval(t *testing.T) {
	db := openVacuumDB(t)
	prev := runVacuum
	var n atomic.Int32
	runVacuum = func(context.Context, *DB) error {
		n.Add(1)
		return errors.New("forced")
	}
	t.Cleanup(func() { runVacuum = prev })

	idle, err := NewVacuumer(db, config.DB{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = idle.Run(ctx)
		close(done)
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done
	if n.Load() != 0 {
		t.Fatal(n.Load())
	}

	v, err := NewVacuumer(db, config.DB{VacuumInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		_ = v.Run(ctx)
		close(stopped)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for n.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-stopped
	if n.Load() < 2 {
		t.Fatal(n.Load())
	}
}
