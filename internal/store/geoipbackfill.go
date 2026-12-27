package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// GeoIPFill is the GeoIP outcome to store for one address.
// Addr is the IP text stored in flows.src or flows.dst. It is not rewritten.
// Outcome is value, no_data, or skipped.
// Country, Region, City, Lat, and Lon are written only when Outcome is value.
// A nil Lat or Lon stores a null coordinate.
type GeoIPFill struct {
	Addr    string
	Outcome string
	Country string
	Region  string
	City    string
	Lat     *float64
	Lon     *float64
}

// GeoIPBackfillStats counts flow rows whose GeoIP columns changed.
// SrcRows is the source side. DstRows is the destination side.
type GeoIPBackfillStats struct {
	SrcRows int64
	DstRows int64
}

const (
	geoipBackfillPageDefault = 100
	geoipBackfillPageMax     = 500
)

// GeoIPBackfillPage is one page of addresses that still need a GeoIP outcome.
// Addrs is ordered by the stored address text. An empty page is an empty slice.
// NextCursor is the last address on this page when another page remains.
// It is empty when there is no next page. The API seals that text before returning it.
type GeoIPBackfillPage struct {
	Addrs      []string
	NextCursor string
}

// GeoIPBackfillAddrs returns one page of distinct endpoint addresses in w whose GeoIP
// outcome is not_configured, no_data, or error. Value and skipped rows are omitted.
// after is the last address from the previous page, or empty for the first page.
// Addresses less than or equal to after are omitted. The comparison is the stored text.
// limit 0 uses 100. A limit above 500, or a negative limit, is ErrBadFilter.
// Unbounded false with End not after Start is ErrBadFilter.
// A canceled ctx returns ErrQueryTimeout. Any other failure is the database error.
func (q *Query) GeoIPBackfillAddrs(ctx context.Context, w ASNBackfillWindow, after string, limit int) (GeoIPBackfillPage, error) {
	page := GeoIPBackfillPage{Addrs: []string{}}
	if err := q.ready(ctx); err != nil {
		return page, err
	}
	if !w.Unbounded && !w.End.After(w.Start) {
		return page, ErrBadFilter
	}
	lim, err := pageLimit(limit, geoipBackfillPageDefault, geoipBackfillPageMax)
	if err != nil {
		return page, err
	}
	stmt := q.db.stmts.geoipBackfillAddrs
	args := []any{after, lim + 1}
	if !w.Unbounded {
		stmt = q.db.stmts.geoipBackfillAddrsWindow
		ms0, ms1 := w.Start.UnixMilli(), w.End.UnixMilli()
		args = []any{ms0, ms1, ms0, ms1, after, lim + 1}
	}
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return page, mapErr(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return page, mapErr(ctx, err)
		}
		if len(page.Addrs) == lim {
			page.NextCursor = page.Addrs[len(page.Addrs)-1]
			break
		}
		page.Addrs = append(page.Addrs, addr)
	}
	if err := rows.Err(); err != nil {
		return page, mapErr(ctx, err)
	}
	return page, nil
}

// ApplyGeoIPBackfill writes fills onto flows in w.
// A fill changes src when flows.src equals Addr, and dst when flows.dst equals Addr.
// Rows whose outcome is value or skipped are left as stored.
// not_configured, no_data, and error take the fill's outcome and location fields.
// geo_country_5m and geo_path_5m are not rebuilt. Traffic rollups stay as they were at ingest.
// fills may be empty, which changes nothing and returns zero counts.
// A nil db returns ErrNilDep. A canceled ctx returns ErrQueryTimeout.
// An empty Addr, a duplicate Addr, or an outcome other than value, no_data, or skipped
// returns an error and writes nothing. Any other failure is the database error.
func (db *DB) ApplyGeoIPBackfill(ctx context.Context, w ASNBackfillWindow, fills []GeoIPFill) (GeoIPBackfillStats, error) {
	if db == nil || db.pool == nil {
		return GeoIPBackfillStats{}, fmt.Errorf("%w: db", ErrNilDep)
	}
	if ctx == nil || ctx.Err() != nil {
		return GeoIPBackfillStats{}, ErrQueryTimeout
	}
	if !w.Unbounded && !w.End.After(w.Start) {
		return GeoIPBackfillStats{}, ErrBadFilter
	}
	if err := validateGeoFills(fills); err != nil {
		return GeoIPBackfillStats{}, err
	}
	if len(fills) == 0 {
		return GeoIPBackfillStats{}, nil
	}
	conn, release, err := db.connContext(ctx)
	if err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	defer release()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
		_, _ = db.connExec(context.Background(), conn, db.stmts.dropGeoIPFill)
	}()
	if _, err := db.connExec(ctx, conn, db.stmts.createGeoIPFill); err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	if err := insertGeoFills(ctx, db, conn, fills); err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	src, err := updateGeoIPSide(ctx, db, conn, "src", w)
	if err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	dst, err := updateGeoIPSide(ctx, db, conn, "dst", w)
	if err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return GeoIPBackfillStats{}, mapErr(ctx, err)
	}
	committed = true
	return GeoIPBackfillStats{SrcRows: src, DstRows: dst}, nil
}

func validateGeoFills(fills []GeoIPFill) error {
	seen := make(map[string]struct{}, len(fills))
	for _, f := range fills {
		if f.Addr == "" {
			return errors.New("store: empty geoip backfill address")
		}
		switch f.Outcome {
		case "value", "no_data", "skipped":
		default:
			return errors.New("store: geoip backfill outcome")
		}
		if _, ok := seen[f.Addr]; ok {
			return errors.New("store: duplicate geoip backfill address")
		}
		seen[f.Addr] = struct{}{}
	}
	return nil
}

func insertGeoFills(ctx context.Context, db *DB, conn *sql.Conn, fills []GeoIPFill) error {
	stmt, err := db.connPrepareSQL(ctx, conn, "insert_geoip_fill.sql")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, f := range fills {
		var country, region, city, lat, lon any
		if f.Outcome == "value" {
			if f.Country != "" {
				country = f.Country
			}
			if f.Region != "" {
				region = f.Region
			}
			if f.City != "" {
				city = f.City
			}
			if f.Lat != nil && f.Lon != nil {
				lat, lon = *f.Lat, *f.Lon
			}
		}
		if _, err := stmt.ExecContext(ctx, f.Addr, f.Outcome, country, region, city, lat, lon); err != nil {
			return err
		}
	}
	return nil
}

func updateGeoIPSide(ctx context.Context, db *DB, conn *sql.Conn, side string, w ASNBackfillWindow) (int64, error) {
	name := "update_geoip_src.sql"
	if side == "dst" {
		name = "update_geoip_dst.sql"
	}
	args := []any{}
	if !w.Unbounded {
		if side == "dst" {
			name = "update_geoip_dst_window.sql"
		} else {
			name = "update_geoip_src_window.sql"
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
