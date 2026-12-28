package utils

import (
	"context"
	"database/sql"
	"sync"
)

// SQLGate is the process lock around SQLite work on one pool.
// Share is held for one statement, one transaction, one cursor, or one
// connection checkout. Lock is held for VACUUM, which needs to be the only
// connection. A Share that begins while Lock is held waits. Nested Share
// from one goroutine is not used: a second Share while the first is held,
// after Lock has started waiting, would deadlock.
// SQLGate must not be copied after Init.
type SQLGate struct {
	mu     sync.Mutex
	cond   *sync.Cond
	shared int
	writer bool
}

// Init prepares the gate. Call it once after the gate has its final address.
// A later copy of the gate waits on a different mutex.
func (g *SQLGate) Init() {
	g.cond = sync.NewCond(&g.mu)
}

// Share waits until no exclusive lock is held, then records one shared holder.
// The returned function releases that holder. Call it once.
func (g *SQLGate) Share() func() {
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

// ShareContext waits until no exclusive lock is held, then records one shared
// holder. If ctx ends before the share is acquired, ShareContext returns ctx.Err().
func (g *SQLGate) ShareContext(ctx context.Context) (func(), error) {
	if ctx == nil {
		return g.Share(), nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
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
			return nil, err
		}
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
	}, nil
}

// Lock waits until no share is held, then keeps new shares waiting until Unlock.
// A canceled ctx returns before the caller is the exclusive holder.
// The wait is woken when ctx ends. A non-nil error is ctx.Err().
func (g *SQLGate) Lock(ctx context.Context) error {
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

// Unlock releases the exclusive lock and wakes waiters.
func (g *SQLGate) Unlock() {
	g.mu.Lock()
	g.writer = false
	g.cond.Broadcast()
	g.mu.Unlock()
}

// GatedRows is a query cursor. Close returns the connection and then the share.
type GatedRows struct {
	*sql.Rows
	once    sync.Once
	release func()
}

// NewGatedRows holds release until Close. rows is the open cursor.
// release is the Share release for that cursor.
func NewGatedRows(rows *sql.Rows, release func()) *GatedRows {
	return &GatedRows{Rows: rows, release: release}
}

// Close finishes the cursor and lets Vacuum proceed.
// A second call finishes the cursor again and does not release twice.
func (r *GatedRows) Close() error {
	err := r.Rows.Close()
	r.once.Do(r.release)
	return err
}

// GatedRow is one QueryRow. Scan returns the connection and then the share.
type GatedRow struct {
	row     *sql.Row
	err     error
	once    sync.Once
	release func()
}

// NewGatedRow holds release until Scan. row is the pending QueryRow.
// release is the Share release for that row.
func NewGatedRow(row *sql.Row, release func()) *GatedRow {
	return &GatedRow{row: row, release: release}
}

// NewErrorGatedRow returns a GatedRow whose Scan immediately returns err.
func NewErrorGatedRow(err error) *GatedRow {
	return &GatedRow{err: err}
}

// Scan reads the row. It releases the share after the read, including on error.
// A second call releases nothing further and scans again.
func (r *GatedRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer r.once.Do(r.release)
	return r.row.Scan(dest...)
}
