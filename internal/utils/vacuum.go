package utils

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// VacuumRequest is one VACUUM of an open SQLite pool.
type VacuumRequest struct {
	// Path is the main database file.
	Path string
	// Pool is the open pool. Vacuum closes idle connections and runs as
	// the only connection.
	Pool *sql.DB
	// Gate is the pool lock. Vacuum takes the exclusive lock.
	Gate *SQLGate
	// MaxOpen and MaxIdle are the pool limits restored after VACUUM.
	MaxOpen int
	MaxIdle int
	// FreeBytes reports free space on the volume that holds Path.
	// A nil FreeBytes uses FreeBytes.
	FreeBytes func(string) (uint64, error)
	// Exec runs the VACUUM statement. A nil Exec runs VACUUM on Pool.
	Exec func(context.Context) error
	// Name is the log prefix. "sqlite" logs "sqlite vacuum starting".
	Name string
	// ErrPrefix is the error prefix, such as "store" or "dnshist".
	ErrPrefix string
	// Poll is how often progress samples the phase.
	Poll time.Duration
	// Every is how often progress logs while the phase stays the same.
	Every time.Duration
	// MinFreeRatio is the minimum freelist_count / page_count ratio required
	// before VACUUM runs. Zero or negative runs VACUUM unconditionally. When
	// positive and the database has fewer free pages than MinFreeRatio,
	// Vacuum logs Name plus " vacuum skipped" and returns nil without
	// rebuilding the file.
	MinFreeRatio float64
}

// Vacuum rebuilds the database file and returns free pages to the operating system.
// It waits until other SQL on the pool finishes, closes idle connections, and
// runs VACUUM as the only connection. Callers that hold a share on Gate wait
// until Vacuum returns. ctx cancel while waiting returns that error and does
// not start VACUUM. Cancel during VACUUM is passed to the statement.
// A nil Pool or Gate returns an error. When req.MinFreeRatio is positive and
// freelist_count / page_count is below that threshold (or freelist_count is
// zero), Vacuum skips rebuilding and returns nil. When free space on the
// database volume is known and is less than the size of the database file,
// Vacuum returns an error and does not run the statement. A free-space error
// is logged and VACUUM still runs. While the statement runs, Vacuum samples
// the approximate phase and logs Name plus " vacuum progress" when that phase
// changes, and on the heartbeat period while the phase stays the same. A nil
// error means SQLite finished the rebuild or skipped it below MinFreeRatio.
// Rows are unchanged.
func Vacuum(ctx context.Context, req VacuumRequest) error {
	if req.Pool == nil || req.Gate == nil {
		return fmt.Errorf("%s: nil db", req.ErrPrefix)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(req.Path)
	if err != nil {
		return fmt.Errorf("%s: vacuum stat: %w", req.ErrPrefix, err)
	}
	before := info.Size()
	if err := req.Gate.Lock(ctx); err != nil {
		return err
	}
	defer req.Gate.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.MinFreeRatio > 0 {
		var pageCount, freelistCount int64
		if err := req.Pool.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount); err != nil {
			return fmt.Errorf("%s: vacuum page_count: %w", req.ErrPrefix, err)
		}
		if err := req.Pool.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freelistCount); err != nil {
			return fmt.Errorf("%s: vacuum freelist_count: %w", req.ErrPrefix, err)
		}
		ratio := 0.0
		if pageCount > 0 {
			ratio = float64(freelistCount) / float64(pageCount)
		}
		if freelistCount == 0 || ratio < req.MinFreeRatio {
			slog.Info(req.Name+" vacuum skipped",
				"page_count", pageCount,
				"freelist_count", freelistCount,
				"free_ratio", ratio,
				"min_free_ratio", req.MinFreeRatio)
			return nil
		}
	}
	freeFn := req.FreeBytes
	if freeFn == nil {
		freeFn = FreeBytes
	}
	if before > 0 {
		free, freeErr := freeFn(req.Path)
		if freeErr != nil {
			slog.Warn(req.Name+" vacuum disk free", "err", freeErr)
		} else if free < uint64(before) {
			return fmt.Errorf("%s: vacuum needs %d bytes free, have %d", req.ErrPrefix, before, free)
		}
	}

	req.Pool.SetMaxIdleConns(0)
	req.Pool.SetMaxOpenConns(1)
	defer func() {
		req.Pool.SetMaxOpenConns(req.MaxOpen)
		req.Pool.SetMaxIdleConns(req.MaxIdle)
	}()

	slog.Info(req.Name+" vacuum starting", "bytes", before)
	start := time.Now()
	stopProgress := StartVacuumProgress(req.Path, req.Name+" vacuum progress", start, req.Poll, req.Every)
	defer stopProgress()
	exec := req.Exec
	if exec == nil {
		exec = func(ctx context.Context) error {
			_, err := req.Pool.ExecContext(ctx, "VACUUM")
			return err
		}
	}
	if err := exec(ctx); err != nil {
		return fmt.Errorf("%s: vacuum: %w", req.ErrPrefix, err)
	}
	stopProgress()
	after := before
	if st, err := os.Stat(req.Path); err == nil {
		after = st.Size()
	}
	slog.Info(req.Name+" vacuum finished", "before_bytes", before, "after_bytes", after, "duration", time.Since(start))
	return nil
}

// RunVacuumLoop waits interval, then calls run, until ctx is canceled.
// The first pass waits one interval. Later passes wait that same interval
// after the previous pass returns, including after a failed pass.
// A pass that runs longer than the interval does not start another pass
// until a full interval has elapsed after it returns.
// A pass error is logged as errMsg. It does not stop the loop.
// A non-positive interval waits for ctx and does not call run.
// The returned error is nil. run is the VACUUM call for one pass.
func RunVacuumLoop(ctx context.Context, interval time.Duration, run func(context.Context) error, errMsg string) error {
	if interval <= 0 {
		<-ctx.Done()
		return nil
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if ctx.Err() != nil {
				return nil
			}
			if err := run(ctx); err != nil && ctx.Err() == nil {
				slog.Error(errMsg, "err", err)
			}
			timer.Reset(interval)
		}
	}
}

// VacuumSnap is the file and process sizes used to name a vacuum phase.
type VacuumSnap struct {
	// DBBytes is the size of the main database file.
	DBBytes int64
	// WALBytes is the size of the WAL file. A missing WAL is 0.
	WALBytes int64
	// RSSBytes is process RSS when HasRSS is true.
	RSSBytes uint64
	// HasRSS reports whether RSSBytes was read from the host.
	HasRSS bool
}

// fileBytes is the size of path. A missing file is 0 bytes.
func fileBytes(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return st.Size(), nil
}

// SnapshotVacuum reads the database file at path, its WAL, and process RSS.
// path is the main database file. The WAL path is path plus "-wal".
// A missing database file is returned as an error. A missing WAL is 0 bytes.
// RSS is omitted when ProcessRSS fails.
func SnapshotVacuum(path string) (VacuumSnap, error) {
	var snap VacuumSnap
	dbBytes, err := os.Stat(path)
	if err != nil {
		return snap, err
	}
	snap.DBBytes = dbBytes.Size()
	walBytes, err := fileBytes(path + "-wal")
	if err != nil {
		return snap, err
	}
	snap.WALBytes = walBytes
	if rss, err := ProcessRSS(); err == nil {
		snap.RSSBytes = rss
		snap.HasRSS = true
	}
	return snap, nil
}

// VacuumPhase names the approximate VACUUM stage from sizes taken at the
// start of the pass and sizes taken now.
// shrinking means the main file is smaller than at the start.
// writing means the WAL is larger than at the start.
// copying means those file sizes still match the start of the pass.
func VacuumPhase(began, now VacuumSnap) string {
	if began.DBBytes > 0 && now.DBBytes < began.DBBytes {
		return "shrinking"
	}
	if now.WALBytes > began.WALBytes {
		return "writing"
	}
	return "copying"
}

// logVacuumProgress writes one info line for the current approximate phase.
func logVacuumProgress(msg string, started time.Time, began, now VacuumSnap) {
	attrs := []any{
		"phase", VacuumPhase(began, now),
		"elapsed", time.Since(started),
		"before_bytes", began.DBBytes,
		"db_bytes", now.DBBytes,
		"wal_bytes", now.WALBytes,
	}
	if now.HasRSS {
		attrs = append(attrs, "rss_bytes", now.RSSBytes)
	}
	slog.Info(msg, attrs...)
}

// StartVacuumProgress samples the approximate phase of the database at path
// every poll until the returned stop function runs.
// msg is the slog message for each progress and snapshot-error line.
// started is the time the VACUUM statement began; progress lines report
// elapsed time from that instant. poll is the sample period. every is how
// often the monitor logs while the phase stays the same. A poll or every
// that is zero or negative is treated as one second and ten seconds.
// The monitor logs msg when the phase changes, and again on the heartbeat
// period while the phase stays the same. The first heartbeat is after every. stop is
// safe to call more than once. A snapshot error is logged at warn and that
// tick is skipped. StartVacuumProgress does not run VACUUM and does not
// open SQLite.
func StartVacuumProgress(path, msg string, started time.Time, poll, every time.Duration) func() {
	if poll <= 0 {
		poll = time.Second
	}
	if every <= 0 {
		every = 10 * time.Second
	}
	began, err := SnapshotVacuum(path)
	if err != nil {
		slog.Warn(msg, "err", err)
	}
	lastPhase := ""
	if err == nil {
		lastPhase = VacuumPhase(began, began)
	}
	lastLog := started
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(poll)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				now, snapErr := SnapshotVacuum(path)
				if snapErr != nil {
					slog.Warn(msg, "err", snapErr)
					continue
				}
				phase := VacuumPhase(began, now)
				if phase == lastPhase && time.Since(lastLog) < every {
					continue
				}
				logVacuumProgress(msg, started, began, now)
				lastPhase = phase
				lastLog = time.Now()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}
