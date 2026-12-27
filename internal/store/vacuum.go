package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
)

// sqlGate is the process lock around SQLite work on one pool.
// share is held for one statement, or for one connection checkout.
// lock is held for VACUUM, which needs to be the only connection.
// A share that begins while lock is held waits. Nested share from one
// goroutine is not used: a second share while the first is held, after
// lock has started waiting, would deadlock.
// sqlGate must not be copied after cond is set.
type sqlGate struct {
	mu     sync.Mutex
	cond   *sync.Cond
	shared int
	writer bool
}

func (g *sqlGate) share() func() {
	g.mu.Lock()
	for g.writer {
		g.cond.Wait()
	}
	g.shared++
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		g.shared--
		if g.shared == 0 {
			g.cond.Broadcast()
		}
		g.mu.Unlock()
	}
}

// lock waits until no share is held, then keeps new shares waiting until unlock.
// A canceled ctx returns before the caller is the exclusive holder.
// The wait is woken when ctx ends.
func (g *sqlGate) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	g.mu.Lock()
	stop := context.AfterFunc(ctx, func() {
		g.mu.Lock()
		g.cond.Broadcast()
		g.mu.Unlock()
	})
	defer stop()
	for g.writer {
		if err := ctx.Err(); err != nil {
			g.mu.Unlock()
			return err
		}
		g.cond.Wait()
	}
	g.writer = true
	for g.shared > 0 {
		if err := ctx.Err(); err != nil {
			g.writer = false
			g.cond.Broadcast()
			g.mu.Unlock()
			return err
		}
		g.cond.Wait()
	}
	g.mu.Unlock()
	return nil
}

func (g *sqlGate) unlock() {
	g.mu.Lock()
	g.writer = false
	g.cond.Broadcast()
	g.mu.Unlock()
}

// gatedRows is a query cursor. Close returns the connection and then the share.
type gatedRows struct {
	*sql.Rows
	once    sync.Once
	release func()
}

// Close finishes the cursor and lets Vacuum proceed.
// A second call finishes the cursor again and does not release twice.
func (r *gatedRows) Close() error {
	err := r.Rows.Close()
	r.once.Do(r.release)
	return err
}

// gatedRow is one QueryRow. Scan returns the connection and then the share.
type gatedRow struct {
	row     *sql.Row
	once    sync.Once
	release func()
}

// Scan reads the row. It releases the share after the read, including on error.
// A second call releases nothing further and scans again.
func (r *gatedRow) Scan(dest ...any) error {
	defer r.once.Do(r.release)
	return r.row.Scan(dest...)
}

func (db *DB) stmtExec(ctx context.Context, stmt *sql.Stmt, args ...any) (sql.Result, error) {
	release := db.gate.share()
	defer release()
	return stmt.ExecContext(ctx, args...)
}

func (db *DB) stmtQuery(ctx context.Context, stmt *sql.Stmt, args ...any) (*gatedRows, error) {
	release := db.gate.share()
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		release()
		return nil, err
	}
	return &gatedRows{Rows: rows, release: release}, nil
}

func (db *DB) stmtQueryRow(ctx context.Context, stmt *sql.Stmt, args ...any) *gatedRow {
	release := db.gate.share()
	return &gatedRow{row: stmt.QueryRowContext(ctx, args...), release: release}
}

// connContext checks out one connection and holds the share until release.
// release closes the connection and then the share. A second release does neither.
// The caller rolls back or commits before release. Vacuum waits until release.
func (db *DB) connContext(ctx context.Context) (*sql.Conn, func(), error) {
	release := db.gate.share()
	conn, err := db.pool.Conn(ctx)
	if err != nil {
		release()
		return nil, nil, err
	}
	var once sync.Once
	done := func() {
		once.Do(func() {
			conn.Close()
			release()
		})
	}
	return conn, done, nil
}

// runVacuum is the VACUUM call the timer uses.
// Tests replace it to count passes without rebuilding a database.
var runVacuum = func(ctx context.Context, db *DB) error {
	return db.Vacuum(ctx)
}

// Vacuum rebuilds the database file and returns free pages to the operating system.
// It waits until other SQL on this pool finishes, closes idle connections, and
// runs VACUUM as the only connection. Callers of exec, query, and conn on this
// pool wait until Vacuum returns. ctx cancel while waiting returns that error
// and does not start VACUUM. Cancel during VACUUM is passed to the statement.
// A nil db returns ErrNilDep. When free space on the database volume is known
// and is less than the size of the database file, Vacuum returns an error and
// does not run the statement. A statfs error is logged and VACUUM still runs.
// A nil error means SQLite finished the rebuild. Rows are unchanged.
func (db *DB) Vacuum(ctx context.Context) error {
	if db == nil || db.pool == nil {
		return fmt.Errorf("%w: db", ErrNilDep)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(db.path)
	if err != nil {
		return fmt.Errorf("store: vacuum stat: %w", err)
	}
	before := info.Size()
	if before > 0 {
		free, freeErr := freeBytes(db.path)
		if freeErr != nil {
			slog.Warn("sqlite vacuum disk free", "err", freeErr)
		} else if free < uint64(before) {
			return fmt.Errorf("store: vacuum needs %d bytes free, have %d", before, free)
		}
	}
	if err := db.gate.lock(ctx); err != nil {
		return err
	}
	defer db.gate.unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	db.pool.SetMaxIdleConns(0)
	db.pool.SetMaxOpenConns(1)
	defer func() {
		db.pool.SetMaxOpenConns(db.maxOpen)
		db.pool.SetMaxIdleConns(db.maxIdle)
	}()

	slog.Info("sqlite vacuum starting", "bytes", before)
	start := time.Now()
	if _, err := db.pool.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("store: vacuum: %w", err)
	}
	after := before
	if st, err := os.Stat(db.path); err == nil {
		after = st.Size()
	}
	slog.Info("sqlite vacuum finished", "before_bytes", before, "after_bytes", after, "duration", time.Since(start))
	return nil
}

// Vacuumer runs VACUUM on a period. It is not on the UDP path.
// Run is safe to call once.
type Vacuumer struct {
	db       *DB
	interval time.Duration
}

// NewVacuumer stores the pool and the period.
// db is the opened pool. cfg.VacuumInterval is how long Run waits between
// passes. Zero and negative intervals do not run VACUUM; Run then waits until
// ctx is canceled. The duration is used as given: a zero value is not replaced
// with another period. A nil db returns ErrNilDep. NewVacuumer does not vacuum
// and does not start a goroutine.
func NewVacuumer(db *DB, cfg config.DB) (*Vacuumer, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: db", ErrNilDep)
	}
	return &Vacuumer{db: db, interval: cfg.VacuumInterval}, nil
}

// Run vacuums until ctx is canceled, then returns nil.
// The first pass waits one interval. Later passes wait that same interval
// after the previous pass returns, including after a failed pass.
// A pass that runs longer than the interval does not start another pass
// until a full interval has elapsed after it returns.
// A pass error is logged. It does not stop the loop.
// A non-positive interval waits for ctx and does not vacuum.
// The returned error is nil.
func (v *Vacuumer) Run(ctx context.Context) error {
	if v.interval <= 0 {
		<-ctx.Done()
		return nil
	}
	timer := time.NewTimer(v.interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if ctx.Err() != nil {
				return nil
			}
			if err := runVacuum(ctx, v.db); err != nil && ctx.Err() == nil {
				slog.Error("sqlite vacuum", "err", err)
			}
			timer.Reset(v.interval)
		}
	}
}
