package dnshist

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
)

func openVacuumDNS(t *testing.T) *DB {
	t.Helper()
	db, err := Open(config.DNS{
		Database:  filepath.Join(t.TempDir(), "dns.db"),
		Retention: 168 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func dirtyDNSFreelist(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	keep := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	client := netip.MustParseAddr("127.0.0.1")
	server := netip.MustParseAddr("127.0.0.53")
	write := func(ts time.Time, id uint16) {
		t.Helper()
		parsed, err := Parse(encodeQuery(id, "example.com", 1))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Write(ctx, Event{
			Time: ts, Iface: "lo", IPVer: 4, Proto: "udp",
			Src: client, SrcPort: 54321, Dst: server, DstPort: 53, Message: &parsed,
		}); err != nil {
			t.Fatal(err)
		}
	}
	write(keep, 1)
	for i := 0; i < 200; i++ {
		write(old.Add(time.Duration(i)*time.Millisecond), uint16(i+2))
	}
	if err := db.Sweep(ctx, keep); err != nil {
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
	db := openVacuumDNS(t)
	dirtyDNSFreelist(t, db)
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
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	keep := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	page, err := q.Messages(context.Background(), MessageFilter{
		Range: Range{Start: keep.Add(-time.Minute), End: keep.Add(time.Minute), TZ: "UTC"},
		Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("messages %d", len(page.Messages))
	}
	if got := db.pool.Stats().MaxOpenConnections; got != poolConns {
		t.Fatal(got)
	}
}

func TestVacuumRejectsNilAndCanceled(t *testing.T) {
	if err := (*DB)(nil).Vacuum(context.Background()); err == nil {
		t.Fatal("nil db")
	}
	db := openVacuumDNS(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.Vacuum(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestVacuumWaitsForSharedSQL(t *testing.T) {
	db := openVacuumDNS(t)
	release := db.gate.Share()
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := db.Vacuum(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestVacuumNeedsFreeSpace(t *testing.T) {
	db := openVacuumDNS(t)
	dirtyDNSFreelist(t, db)
	prev := freeBytes
	t.Cleanup(func() { freeBytes = prev })
	freeBytes = func(string) (uint64, error) { return 0, nil }
	err := db.Vacuum(context.Background())
	if err == nil || !strings.Contains(err.Error(), "bytes free") {
		t.Fatal(err)
	}
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	keep := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	page, err := q.Messages(context.Background(), MessageFilter{
		Range: Range{Start: keep.Add(-time.Minute), End: keep.Add(time.Minute), TZ: "UTC"},
		Limit: 10,
	})
	if err != nil || len(page.Messages) != 1 {
		t.Fatal(err, page)
	}
}

func TestNewVacuumerRejectsNil(t *testing.T) {
	if _, err := NewVacuumer(nil, time.Hour); err == nil {
		t.Fatal("nil db")
	}
}

func TestVacuumerInterval(t *testing.T) {
	db := openVacuumDNS(t)
	prev := runVacuum
	var n atomic.Int32
	runVacuum = func(context.Context, *DB) error {
		n.Add(1)
		return errors.New("forced")
	}
	t.Cleanup(func() { runVacuum = prev })

	idle, err := NewVacuumer(db, 0)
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

	v, err := NewVacuumer(db, 20*time.Millisecond)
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

func TestVacuumIfNeededSkipsCleanAndReclaimsFragmented(t *testing.T) {
	db := openVacuumDNS(t)
	prev := vacuumExec
	var runs atomic.Int32
	var tempStoreSeen atomic.Int32
	vacuumExec = func(ctx context.Context, d *DB) error {
		runs.Add(1)
		var ts int
		if err := d.pool.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&ts); err != nil {
			return err
		}
		tempStoreSeen.Store(int32(ts))
		_, err := d.pool.ExecContext(ctx, "VACUUM")
		return err
	}
	t.Cleanup(func() { vacuumExec = prev })

	if err := db.VacuumIfNeeded(context.Background()); err != nil {
		t.Fatalf("clean VacuumIfNeeded: %v", err)
	}
	if runs.Load() != 0 {
		t.Fatalf("VacuumIfNeeded ran %d times on clean DNS DB, want 0", runs.Load())
	}

	dirtyDNSFreelist(t, db)
	if err := db.VacuumIfNeeded(context.Background()); err != nil {
		t.Fatalf("fragmented VacuumIfNeeded: %v", err)
	}
	if runs.Load() != 1 {
		t.Fatalf("VacuumIfNeeded ran %d times on fragmented DNS DB, want 1", runs.Load())
	}
	if tempStoreSeen.Load() != 1 {
		t.Fatalf("DNS vacuum connection temp_store = %d, want 1 (FILE)", tempStoreSeen.Load())
	}
	var free int
	if err := db.pool.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != 0 {
		t.Fatalf("freelist_count after VacuumIfNeeded = %d, want 0", free)
	}
}
