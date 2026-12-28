package dnshist

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	"github.com/majestrate/vibecollector/internal/utils"

	_ "modernc.org/sqlite"
)

// DB is the DNS history file. Query reads it. The capture writer inserts into it.
// SQL lives in the embedded sql/ files and is prepared at Open.
// Vacuum rebuilds the file. Writers, the sweeper, and queries wait until it returns.
type DB struct {
	pool      *sql.DB
	path      string
	retention time.Duration
	stmts     *stmts
	mu        sync.Mutex
	session   int64
	pending   map[pairKey]pendingQuery
	// gate keeps Vacuum from running beside another statement on this pool.
	gate utils.SQLGate
	// maxOpen and maxIdle are the pool limits Vacuum restores.
	maxOpen int
	maxIdle int
}

type pairKey struct {
	id                   uint16
	client, server       string
	clientPort, servPort uint16
	proto                string
}

type pendingQuery struct {
	id int64
	at time.Time
}

// Event is one captured DNS datagram or reassembled TCP message, or a parse failure.
type Event struct {
	Time    time.Time
	Iface   string
	IPVer   int
	Proto   string
	Src     netip.Addr
	SrcPort uint16
	Dst     netip.Addr
	DstPort uint16
	Message *Message
	Failure string
	Raw     []byte
}

// Open creates or opens the DNS history database at cfg.Database, applies
// goose migrations, prepares every statement in sql/, and sets the pool to
// 4 open connections and 1 idle connection. Every connection uses the DSN
// pragmas: journal_mode=WAL, busy_timeout=5000, synchronous=NORMAL,
// foreign_keys=ON, temp_store=FILE, cache_size=-16000, mmap_size=268435456,
// and wal_autocheckpoint=1000. cfg.Database must be non-empty. The file is
// separate from the flow database. Open does not start capture.
func Open(cfg config.DNS) (*DB, error) {
	if cfg.Database == "" {
		return nil, fmt.Errorf("dnshist: database path is empty")
	}
	dsn := "file:" + cfg.Database +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=temp_store(FILE)" +
		"&_pragma=cache_size(-16000)" +
		"&_pragma=mmap_size(268435456)" +
		"&_pragma=wal_autocheckpoint(1000)"
	pool, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	pool.SetMaxOpenConns(poolConns)
	pool.SetMaxIdleConns(poolIdle)
	if err := applyMigrations(pool); err != nil {
		pool.Close()
		return nil, err
	}
	prepared, err := prepareAll(pool)
	if err != nil {
		pool.Close()
		return nil, err
	}
	ret := cfg.Retention
	if ret <= 0 {
		ret = 168 * time.Hour
	}
	db := &DB{
		pool: pool, path: cfg.Database, retention: ret, stmts: prepared,
		pending: map[pairKey]pendingQuery{},
		maxOpen: poolConns, maxIdle: poolIdle,
	}
	db.gate.Init()
	return db, nil
}

// Path is the database file Open used.
func (db *DB) Path() string {
	if db == nil {
		return ""
	}
	return db.path
}

// Close closes the prepared statements and the pool. A nil DB is a no-op.
func (db *DB) Close() error {
	if db == nil || db.pool == nil {
		return nil
	}
	db.stmts.close()
	db.stmts = nil
	return db.pool.Close()
}

// Checkpoint runs PRAGMA wal_checkpoint(TRUNCATE) on the open DNS history pool
// so WAL frames are folded back into the main database file. Callers invoke it
// during shutdown before Close. A nil DB is a no-op. Any non-nil error is the
// SQLite error returned by the checkpoint statement.
func (db *DB) Checkpoint() error {
	if db == nil || db.pool == nil || db.stmts == nil {
		return nil
	}
	var busy, logFrames, checkpointed int
	return db.stmtQueryRow(context.Background(), db.stmts.walCheckpoint).Scan(&busy, &logFrames, &checkpointed)
}

const (
	// tsFormat is fixed-width UTC RFC3339Nano so SQLite text comparisons match chronological order.
	tsFormat      = "2006-01-02T15:04:05.000000000Z"
	maxPendingMap = 65536
)

func formatTS(t time.Time) string {
	return t.UTC().Format(tsFormat)
}

// BeginSession inserts a capture_session row and returns its id.
func (db *DB) BeginSession(ctx context.Context) (int64, error) {
	res, err := db.stmtExec(ctx, db.stmts.beginSession, formatTS(time.Now()))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	db.mu.Lock()
	db.session = id
	db.mu.Unlock()
	return id, nil
}

// EndSession writes the end time and counters for session id.
func (db *DB) EndSession(ctx context.Context, id int64, captured, dropped, failures int64) error {
	_, err := db.stmtExec(ctx, db.stmts.endSession, formatTS(time.Now()), captured, dropped, failures, id)
	return err
}

// Write stores one event. A decoded message becomes dns_message plus questions,
// records, and A/AAAA address rows. A failure becomes parse_failure.
// Responses are paired to a recent query with the same DNS id and reversed tuple.
func (db *DB) Write(ctx context.Context, ev Event) error {
	return db.WriteBatch(ctx, []Event{ev})
}

// WriteBatch stores all events in a single SQLite transaction. Each decoded
// message becomes a dns_message row plus its question, record, and A/AAAA
// address rows; each failure event becomes a parse_failure row. Responses are
// paired to recent queries from either earlier commits or earlier events in
// the same batch. In-memory pending-query state is updated only after the
// transaction commits, so a failed or canceled batch leaves pending state
// intact. An empty slice is a no-op and returns nil. A nil db returns an error.
func (db *DB) WriteBatch(ctx context.Context, events []Event) error {
	if db == nil || db.pool == nil {
		return fmt.Errorf("dnshist: nil db")
	}
	if len(events) == 0 {
		return nil
	}
	db.mu.Lock()
	session := db.session
	db.mu.Unlock()
	if session == 0 {
		id, err := db.BeginSession(ctx)
		if err != nil {
			return err
		}
		session = id
	}
	release := db.gate.Share()
	defer release()
	tx, err := db.pool.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var (
		insertFailure  *sql.Stmt
		insertMessage  *sql.Stmt
		insertQuestion *sql.Stmt
		insertRecord   *sql.Stmt
		insertAddr     *sql.Stmt
	)
	bind := func(dst **sql.Stmt, base *sql.Stmt) *sql.Stmt {
		if *dst == nil {
			*dst = tx.StmtContext(ctx, base)
		}
		return *dst
	}
	defer func() {
		for _, s := range []*sql.Stmt{insertFailure, insertMessage, insertQuestion, insertRecord, insertAddr} {
			if s != nil {
				_ = s.Close()
			}
		}
	}()

	var (
		added    map[pairKey]pendingQuery
		consumed map[pairKey]struct{}
	)
	for _, ev := range events {
		if ev.Message == nil {
			if _, err := bind(&insertFailure, db.stmts.insertFailure).ExecContext(ctx,
				session, formatTS(ev.Time), ev.Iface, ev.Proto,
				addrText(ev.Src), ev.SrcPort, addrText(ev.Dst), ev.DstPort, ev.Failure, ev.Raw); err != nil {
				return err
			}
			continue
		}
		msg := ev.Message
		var queryID any
		if msg.Response {
			key := responsePairKey(ev, msg.ID)
			if p, ok := added[key]; ok {
				delete(added, key)
				if ev.Time.Sub(p.at).Abs() <= 5*time.Second {
					queryID = p.id
				}
			} else if _, already := consumed[key]; !already {
				if p, ok := db.peekPending(key); ok {
					if consumed == nil {
						consumed = map[pairKey]struct{}{}
					}
					consumed[key] = struct{}{}
					if ev.Time.Sub(p.at).Abs() <= 5*time.Second {
						queryID = p.id
					}
				}
			}
		}
		var rcode any
		if msg.Response {
			rcode = int(msg.RCode)
		}
		var edns, dok any
		if msg.EDNSUDP != nil {
			edns = int(*msg.EDNSUDP)
		}
		if msg.DNSSECOK != nil {
			if *msg.DNSSECOK {
				dok = 1
			} else {
				dok = 0
			}
		}
		qr := 0
		if msg.Response {
			qr = 1
		}
		res, err := bind(&insertMessage, db.stmts.insertMessage).ExecContext(ctx,
			session, formatTS(ev.Time), ev.Iface, ev.IPVer, ev.Proto,
			addrText(ev.Src), ev.SrcPort, addrText(ev.Dst), ev.DstPort,
			msg.ID, qr, msg.Opcode, rcode, btoi(msg.AA), btoi(msg.TC), btoi(msg.RD), btoi(msg.RA), btoi(msg.AD), btoi(msg.CD),
			len(msg.Questions), len(msg.Answers), len(msg.Authority), len(msg.Additional),
			edns, dok, queryID, msg.Payload)
		if err != nil {
			return err
		}
		mid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		for _, q := range msg.Questions {
			if _, err := bind(&insertQuestion, db.stmts.insertQuestion).ExecContext(ctx, mid, q.Name, q.Type, TypeName(q.Type), q.Class); err != nil {
				return err
			}
		}
		if err := db.insertRecordsBatch(ctx, &insertRecord, &insertAddr, bind, mid, "answer", msg.Answers); err != nil {
			return err
		}
		if err := db.insertRecordsBatch(ctx, &insertRecord, &insertAddr, bind, mid, "authority", msg.Authority); err != nil {
			return err
		}
		if err := db.insertRecordsBatch(ctx, &insertRecord, &insertAddr, bind, mid, "additional", msg.Additional); err != nil {
			return err
		}
		if !msg.Response {
			key := queryPairKey(ev, msg.ID)
			if added == nil {
				added = map[pairKey]pendingQuery{}
			}
			added[key] = pendingQuery{id: mid, at: ev.Time}
			delete(consumed, key)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(consumed) > 0 || len(added) > 0 {
		db.mu.Lock()
		for k := range consumed {
			delete(db.pending, k)
		}
		for k, p := range added {
			if len(db.pending) >= maxPendingMap {
				db.prunePendingLocked(p.at)
			}
			if len(db.pending) < maxPendingMap {
				db.pending[k] = p
			}
		}
		db.mu.Unlock()
	}
	return nil
}

func (db *DB) insertRecordsBatch(ctx context.Context, insertRecord, insertAddr **sql.Stmt, bind func(**sql.Stmt, *sql.Stmt) *sql.Stmt, mid int64, section string, recs []Record) error {
	for _, rec := range recs {
		res, err := bind(insertRecord, db.stmts.insertRecord).ExecContext(ctx, mid, section, rec.Name, rec.Type, TypeName(rec.Type), rec.Class, rec.TTL, rec.RData)
		if err != nil {
			return err
		}
		if !rec.Addr.IsValid() {
			continue
		}
		rid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		family := 6
		blob := rec.Addr.AsSlice()
		if rec.Addr.Is4() {
			family = 4
		}
		if _, err := bind(insertAddr, db.stmts.insertAddr).ExecContext(ctx, rid, mid, section, rec.Name, rec.Type, family, rec.Addr.String(), blob, rec.TTL); err != nil {
			return err
		}
	}
	return nil
}

func queryPairKey(ev Event, dnsID uint16) pairKey {
	key := pairKey{id: dnsID, proto: ev.Proto}
	if ev.DstPort == 53 {
		key.client, key.clientPort = addrText(ev.Src), ev.SrcPort
		key.server, key.servPort = addrText(ev.Dst), ev.DstPort
	} else {
		key.client, key.clientPort = addrText(ev.Dst), ev.DstPort
		key.server, key.servPort = addrText(ev.Src), ev.SrcPort
	}
	return key
}

func responsePairKey(ev Event, dnsID uint16) pairKey {
	key := pairKey{id: dnsID, proto: ev.Proto}
	if ev.SrcPort == 53 {
		key.client, key.clientPort = addrText(ev.Dst), ev.DstPort
		key.server, key.servPort = addrText(ev.Src), ev.SrcPort
	} else {
		key.client, key.clientPort = addrText(ev.Src), ev.SrcPort
		key.server, key.servPort = addrText(ev.Dst), ev.DstPort
	}
	return key
}

func (db *DB) peekPending(key pairKey) (pendingQuery, bool) {
	db.mu.Lock()
	defer db.mu.Unlock()
	p, ok := db.pending[key]
	return p, ok
}

func (db *DB) prunePendingLocked(now time.Time) {
	for k, p := range db.pending {
		if now.Sub(p.at).Abs() > 5*time.Second {
			delete(db.pending, k)
		}
	}
}

// Sweep deletes messages older than the retention horizon. Questions, records,
// and address rows cascade. Parse failures older than the same horizon are deleted.
func (db *DB) Sweep(ctx context.Context, now time.Time) error {
	db.mu.Lock()
	db.prunePendingLocked(now)
	db.mu.Unlock()
	cut := formatTS(now.Add(-db.retention))
	release := db.gate.Share()
	defer release()
	tx, err := db.pool.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.StmtContext(ctx, db.stmts.clearMessageLinksBefore).ExecContext(ctx, cut, cut); err != nil {
		return err
	}
	if _, err := tx.StmtContext(ctx, db.stmts.deleteMessagesBefore).ExecContext(ctx, cut); err != nil {
		return err
	}
	if _, err := tx.StmtContext(ctx, db.stmts.deleteFailuresBefore).ExecContext(ctx, cut); err != nil {
		return err
	}
	return tx.Commit()
}

// RunSweeper deletes expired DNS rows until ctx is canceled.
func (db *DB) RunSweeper(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := db.Sweep(ctx, now); err != nil && ctx.Err() == nil {
				slog.Error("dnshist sweep", "err", err)
			}
		}
	}
}

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func btoi(v bool) int {
	if v {
		return 1
	}
	return 0
}
