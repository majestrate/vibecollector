package store

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	"github.com/majestrate/vibecollector/internal/utils"
)

type gatedRows = utils.GatedRows
type gatedRow = utils.GatedRow

func (db *DB) stmtExec(ctx context.Context, stmt *sql.Stmt, args ...any) (sql.Result, error) {
	release, err := db.gate.ShareContext(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return stmt.ExecContext(ctx, args...)
}

func (db *DB) stmtQuery(ctx context.Context, stmt *sql.Stmt, args ...any) (*gatedRows, error) {
	release, err := db.gate.ShareContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		release()
		return nil, err
	}
	return utils.NewGatedRows(rows, release), nil
}

func (db *DB) stmtQueryRow(ctx context.Context, stmt *sql.Stmt, args ...any) *gatedRow {
	release, err := db.gate.ShareContext(ctx)
	if err != nil {
		return utils.NewErrorGatedRow(err)
	}
	return utils.NewGatedRow(stmt.QueryRowContext(ctx, args...), release)
}

// connContext checks out one connection and holds the share until release.
// release closes the connection and then the share. A second release does neither.
// The caller rolls back or commits before release. Vacuum waits until release.
func (db *DB) connContext(ctx context.Context) (*sql.Conn, func(), error) {
	release, err := db.gate.ShareContext(ctx)
	if err != nil {
		return nil, nil, err
	}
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

// Vacuum rebuilds the database file and returns free pages to the operating system.
// It waits until other SQL on this pool finishes, closes idle connections, and
// runs VACUUM as the only connection. Callers of exec, query, and conn on this
// pool wait until Vacuum returns. ctx cancel while waiting returns that error
// and does not start VACUUM. Cancel during VACUUM is passed to the statement.
// A nil db returns ErrNilDep. When free space on the database volume is known
// and is less than the size of the database file, Vacuum returns an error and
// does not run the statement. A statfs error is logged and VACUUM still runs.
// While the statement runs, Vacuum samples the approximate phase every second
// from the database size, the WAL size, and process RSS when the host reports
// it. It logs sqlite vacuum progress when that phase changes, and every 10
// seconds while the phase stays the same. A nil error means SQLite finished
// the rebuild. Rows are unchanged.
func (db *DB) Vacuum(ctx context.Context) error {
	return db.vacuum(ctx, 0)
}

// VacuumIfNeeded rebuilds the database file only when at least 10% of its
// pages are on SQLite's freelist. When freelist_count is zero or below that
// ratio, it logs sqlite vacuum skipped and returns nil without rewriting the
// database. All locking, cancellation, disk-space, and progress behavior
// otherwise matches Vacuum. A nil db returns ErrNilDep.
func (db *DB) VacuumIfNeeded(ctx context.Context) error {
	return db.vacuum(ctx, periodicVacuumMinFreeRatio)
}

func (db *DB) vacuum(ctx context.Context, minFreeRatio float64) error {
	if db == nil || db.pool == nil {
		return fmt.Errorf("%w: db", ErrNilDep)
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
		Name:         "sqlite",
		ErrPrefix:    "store",
		Poll:         vacuumProgressInterval,
		Every:        vacuumProgressEvery,
		MinFreeRatio: minFreeRatio,
	})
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
	return utils.RunVacuumLoop(ctx, v.interval, func(ctx context.Context) error {
		return runVacuum(ctx, v.db)
	}, "sqlite vacuum")
}
