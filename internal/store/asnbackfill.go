package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ASNFill is the ASN outcome to store for one address.
// Addr is the IP text stored in flows.src or flows.dst. It is not rewritten.
// Outcome is value, no_data, or skipped.
// Number and Name are written only when Outcome is value.
// An empty Name stores a null organization.
type ASNFill struct {
	Addr    string
	Outcome string
	Number  uint32
	Name    string
}

// ASNBackfillWindow selects the flows ApplyASNBackfill and ASNBackfillAddrs may change.
// When Unbounded is true, Start and End are ignored and every stored flow is eligible.
// Otherwise the window is the half-open range [Start, End).
type ASNBackfillWindow struct {
	Start, End time.Time
	Unbounded  bool
}

// ASNBackfillStats counts flow rows whose ASN columns changed.
// SrcRows is the source side. DstRows is the destination side.
// A row already stored as value or skipped is not counted.
// A row whose outcome, number, and name already match the fill is not counted.
type ASNBackfillStats struct {
	SrcRows int64
	DstRows int64
}

// ASNBackfillAddrs returns the distinct endpoint addresses in w whose ASN outcome
// is not_configured, no_data, or error. Value and skipped rows are omitted.
// The result is ordered by the stored address text. An empty result is an empty slice.
// Unbounded false with End not after Start is ErrBadFilter.
// A canceled ctx returns ErrQueryTimeout. Any other failure is the database error.
func (q *Query) ASNBackfillAddrs(ctx context.Context, w ASNBackfillWindow) ([]string, error) {
	if err := q.ready(ctx); err != nil {
		return nil, err
	}
	if !w.Unbounded && !w.End.After(w.Start) {
		return nil, ErrBadFilter
	}
	stmt := q.db.stmts.asnBackfillAddrs
	var args []any
	if !w.Unbounded {
		stmt = q.db.stmts.asnBackfillAddrsWindow
		ms0, ms1 := w.Start.UnixMilli(), w.End.UnixMilli()
		args = []any{ms0, ms1, ms0, ms1}
	}
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, mapErr(ctx, err)
		}
		out = append(out, addr)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

// ApplyASNBackfill writes fills onto flows in w.
// A fill changes src when flows.src equals Addr, and dst when flows.dst equals Addr.
// Rows whose outcome is value or skipped are left as stored.
// not_configured, no_data, and error take the fill's outcome, number, and name.
// A value fill with a non-empty Name is also stored in asn_names.
// This does not insert or change asn_1m. Traffic rollups stay as they were at ingest.
// fills may be empty, which changes nothing and returns zero counts.
// A nil db returns ErrNilDep. A canceled ctx returns ErrQueryTimeout.
// An empty Addr, a duplicate Addr, or an outcome other than value, no_data, or skipped
// returns an error and writes nothing. Any other failure is the database error.
func (db *DB) ApplyASNBackfill(ctx context.Context, w ASNBackfillWindow, fills []ASNFill) (ASNBackfillStats, error) {
	if db == nil || db.pool == nil {
		return ASNBackfillStats{}, fmt.Errorf("%w: db", ErrNilDep)
	}
	if ctx == nil || ctx.Err() != nil {
		return ASNBackfillStats{}, ErrQueryTimeout
	}
	if !w.Unbounded && !w.End.After(w.Start) {
		return ASNBackfillStats{}, ErrBadFilter
	}
	if err := validateFills(fills); err != nil {
		return ASNBackfillStats{}, err
	}
	if len(fills) == 0 {
		return ASNBackfillStats{}, nil
	}
	conn, release, err := db.connContext(ctx)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	defer release()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
		_, _ = db.connExec(context.Background(), conn, db.stmts.dropASNFill)
	}()
	if _, err := db.connExec(ctx, conn, db.stmts.createASNFill); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	if err := insertFills(ctx, db, conn, fills); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	src, err := updateASNSide(ctx, db, conn, "src", w)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	dst, err := updateASNSide(ctx, db, conn, "dst", w)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	if _, err := db.connExecSQL(ctx, conn, "insert_asn_names_from_fill.sql", time.Now().UTC().UnixMilli()); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	committed = true
	return ASNBackfillStats{SrcRows: src, DstRows: dst}, nil
}

func validateFills(fills []ASNFill) error {
	seen := make(map[string]struct{}, len(fills))
	for _, f := range fills {
		if f.Addr == "" {
			return errors.New("store: empty asn backfill address")
		}
		switch f.Outcome {
		case "value", "no_data", "skipped":
		default:
			return errors.New("store: asn backfill outcome")
		}
		if _, ok := seen[f.Addr]; ok {
			return errors.New("store: duplicate asn backfill address")
		}
		seen[f.Addr] = struct{}{}
	}
	return nil
}

func insertFills(ctx context.Context, db *DB, conn *sql.Conn, fills []ASNFill) error {
	stmt, err := db.connPrepareSQL(ctx, conn, "insert_asn_fill.sql")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, f := range fills {
		var asn, name any
		if f.Outcome == "value" {
			asn = int64(f.Number)
			if f.Name != "" {
				name = f.Name
			}
		}
		if _, err := stmt.ExecContext(ctx, f.Addr, f.Outcome, asn, name); err != nil {
			return err
		}
	}
	return nil
}

func updateASNSide(ctx context.Context, db *DB, conn *sql.Conn, side string, w ASNBackfillWindow) (int64, error) {
	name := "update_asn_src.sql"
	if side == "dst" {
		name = "update_asn_dst.sql"
	}
	args := []any{}
	if !w.Unbounded {
		if side == "dst" {
			name = "update_asn_dst_window.sql"
		} else {
			name = "update_asn_src_window.sql"
		}
		args = append(args, w.Start.UnixMilli(), w.End.UnixMilli())
	}
	res, err := db.connExecSQL(ctx, conn, name, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}
