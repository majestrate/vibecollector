package dnshist

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/majestrate/vibecollector/internal/utils"
)

const (
	poolConns = 4
	poolIdle  = 1
)

type gatedRows = utils.GatedRows
type gatedRow = utils.GatedRow

func (db *DB) stmtExec(ctx context.Context, stmt *sql.Stmt, args ...any) (sql.Result, error) {
	release := db.gate.Share()
	defer release()
	return stmt.ExecContext(ctx, args...)
}

func (db *DB) stmtQuery(ctx context.Context, stmt *sql.Stmt, args ...any) (*gatedRows, error) {
	release := db.gate.Share()
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		release()
		return nil, err
	}
	return utils.NewGatedRows(rows, release), nil
}

func (db *DB) stmtQueryRow(ctx context.Context, stmt *sql.Stmt, args ...any) *gatedRow {
	release := db.gate.Share()
	return utils.NewGatedRow(stmt.QueryRowContext(ctx, args...), release)
}

// freeBytes is free space, in bytes, on the volume that holds path.
// Tests replace it to force the free-space check without filling the disk.
var freeBytes = utils.FreeBytes

const periodicVacuumMinFreeRatio = 0.10

// runVacuum is the VACUUM call the timer uses.
// Tests replace it to count passes without rebuilding a database.
var runVacuum = func(ctx context.Context, db *DB) error {
	return db.VacuumIfNeeded(ctx)
}

// vacuumExec runs the VACUUM statement. Tests replace it to hold the
// statement open long enough for a progress tick.
var vacuumExec = func(ctx context.Context, db *DB) error {
	_, err := db.pool.ExecContext(ctx, "VACUUM")
	return err
}

// vacuumProgressInterval is how often Vacuum samples the approximate phase.
// Tests shorten it so a blocked VACUUM produces a progress line.
var vacuumProgressInterval = time.Second

// vacuumProgressEvery is how often Vacuum logs the phase when it has not changed.
// Tests shorten it so a blocked VACUUM produces a heartbeat line.
var vacuumProgressEvery = 10 * time.Second

// Vacuum rebuilds the DNS history file and returns free pages to the operating system.
// It waits until other SQL on this pool finishes, closes idle connections, and
// runs VACUUM as the only connection. Callers of writes, queries, and the
// sweeper wait until Vacuum returns. ctx cancel while waiting returns that
// error and does not start VACUUM. Cancel during VACUUM is passed to the
// statement. A nil db returns an error. When free space on the database
// volume is known and is less than the size of the database file, Vacuum
// returns an error and does not run the statement. A statfs error is logged
// and VACUUM still runs. While the statement runs, Vacuum samples the
// approximate phase every second from the database size, the WAL size, and
// process RSS when the host reports it. It logs dns vacuum progress when that
// phase changes, and every 10 seconds while the phase stays the same. A nil
// error means SQLite finished the rebuild. Rows are unchanged.
func (db *DB) Vacuum(ctx context.Context) error {
	return db.vacuum(ctx, 0)
}

// VacuumIfNeeded rebuilds the DNS history file only when at least 10% of its
// pages are on SQLite's freelist. When freelist_count is zero or below that
// ratio, it logs dns vacuum skipped and returns nil without rewriting the
// database. All locking, cancellation, disk-space, and progress behavior
// otherwise matches Vacuum. A nil db returns an error.
func (db *DB) VacuumIfNeeded(ctx context.Context) error {
	return db.vacuum(ctx, periodicVacuumMinFreeRatio)
}

func (db *DB) vacuum(ctx context.Context, minFreeRatio float64) error {
	if db == nil || db.pool == nil {
		return fmt.Errorf("dnshist: nil db")
	}
	return utils.Vacuum(ctx, utils.VacuumRequest{
		Path:      db.path,
		Pool:      db.pool,
		Gate:      &db.gate,
		MaxOpen:   db.maxOpen,
		MaxIdle:   db.maxIdle,
		FreeBytes: freeBytes,
		Exec: func(ctx context.Context) error {
			return vacuumExec(ctx, db)
		},
		Name:         "dns",
		ErrPrefix:    "dnshist",
		Poll:         vacuumProgressInterval,
		Every:        vacuumProgressEvery,
		MinFreeRatio: minFreeRatio,
	})
}

// Vacuumer runs VACUUM on the DNS history file on a period.
// Run is safe to call once.
type Vacuumer struct {
	db       *DB
	interval time.Duration
}

// NewVacuumer stores the pool and the period.
// db is the opened DNS pool. interval is how long Run waits between passes.
// Zero and negative intervals do not run VACUUM; Run then waits until ctx
// is canceled. A nil db returns an error. NewVacuumer does not vacuum and
// does not start a goroutine.
func NewVacuumer(db *DB, interval time.Duration) (*Vacuumer, error) {
	if db == nil {
		return nil, fmt.Errorf("dnshist: nil db")
	}
	return &Vacuumer{db: db, interval: interval}, nil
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
	return utils.RunVacuumLoop(ctx, v.interval, func(ctx context.Context) error {
		return runVacuum(ctx, v.db)
	}, "dns vacuum")
}
