package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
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
	const outcomes = `IN ('not_configured','no_data','error')`
	var (
		qs   string
		args []any
	)
	if w.Unbounded {
		qs = `SELECT addr FROM (
			SELECT src AS addr FROM flows WHERE src_asn_outcome ` + outcomes + `
			UNION
			SELECT dst AS addr FROM flows WHERE dst_asn_outcome ` + outcomes + `
		) ORDER BY addr`
	} else {
		qs = `SELECT addr FROM (
			SELECT src AS addr FROM flows WHERE src_asn_outcome ` + outcomes + ` AND flow_start_ms >= ? AND flow_start_ms < ?
			UNION
			SELECT dst AS addr FROM flows WHERE dst_asn_outcome ` + outcomes + ` AND flow_start_ms >= ? AND flow_start_ms < ?
		) ORDER BY addr`
		ms0, ms1 := w.Start.UnixMilli(), w.End.UnixMilli()
		args = []any{ms0, ms1, ms0, ms1}
	}
	rows, err := q.db.pool.QueryContext(ctx, qs, args...)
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
	conn, err := db.pool.Conn(ctx)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
		_, _ = conn.ExecContext(context.Background(), "DROP TABLE IF EXISTS asn_fill")
	}()
	if _, err := conn.ExecContext(ctx, `CREATE TEMP TABLE asn_fill (
		addr TEXT PRIMARY KEY,
		outcome TEXT NOT NULL,
		asn INTEGER,
		name TEXT
	)`); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	if err := insertFills(ctx, conn, fills); err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	src, err := updateASNSide(ctx, conn, "src", w)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	dst, err := updateASNSide(ctx, conn, "dst", w)
	if err != nil {
		return ASNBackfillStats{}, mapErr(ctx, err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO asn_names (asn, name, updated_ms)
		SELECT asn, name, ?
		FROM asn_fill
		WHERE outcome = 'value' AND name IS NOT NULL AND name != ''
		ON CONFLICT(asn) DO UPDATE SET
			name = excluded.name,
			updated_ms = excluded.updated_ms
		WHERE excluded.updated_ms >= asn_names.updated_ms`, time.Now().UTC().UnixMilli()); err != nil {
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

func insertFills(ctx context.Context, conn *sql.Conn, fills []ASNFill) error {
	const chunk = 400
	for i := 0; i < len(fills); i += chunk {
		end := i + chunk
		if end > len(fills) {
			end = len(fills)
		}
		part := fills[i:end]
		var b strings.Builder
		b.WriteString(`INSERT INTO asn_fill (addr, outcome, asn, name) VALUES `)
		args := make([]any, 0, len(part)*4)
		for j, f := range part {
			if j > 0 {
				b.WriteString(",")
			}
			b.WriteString("(?,?,?,?)")
			var asn, name any
			if f.Outcome == "value" {
				asn = int64(f.Number)
				if f.Name != "" {
					name = f.Name
				}
			}
			args = append(args, f.Addr, f.Outcome, asn, name)
		}
		if _, err := conn.ExecContext(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func updateASNSide(ctx context.Context, conn *sql.Conn, side string, w ASNBackfillWindow) (int64, error) {
	qs := `UPDATE flows SET ` + side + `_asn_outcome = (SELECT outcome FROM asn_fill WHERE addr = flows.` + side + `),
		` + side + `_asn = (SELECT asn FROM asn_fill WHERE addr = flows.` + side + `),
		` + side + `_asn_name = (SELECT name FROM asn_fill WHERE addr = flows.` + side + `)
		WHERE ` + side + `_asn_outcome IN ('not_configured','no_data','error')
		AND ` + side + ` IN (SELECT addr FROM asn_fill)
		AND (` + side + `_asn_outcome IS NOT (SELECT outcome FROM asn_fill WHERE addr = flows.` + side + `)
			OR ` + side + `_asn IS NOT (SELECT asn FROM asn_fill WHERE addr = flows.` + side + `)
			OR ` + side + `_asn_name IS NOT (SELECT name FROM asn_fill WHERE addr = flows.` + side + `))`
	args := []any{}
	if !w.Unbounded {
		qs += ` AND flow_start_ms >= ? AND flow_start_ms < ?`
		args = append(args, w.Start.UnixMilli(), w.End.UnixMilli())
	}
	res, err := conn.ExecContext(ctx, qs, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}
