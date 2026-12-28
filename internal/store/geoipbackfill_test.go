package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestGeoIPBackfill(t *testing.T) {
	db := openQueryDB(t, 6*time.Hour)
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Minute).Add(-30 * time.Minute)
	end := start.Add(time.Hour)
	outside := start.Add(-2 * time.Hour)
	insertGeoIPFlow(t, db, start.Add(time.Minute), "8.8.8.8", "1.1.1.1", "not_configured", "no_data", "", "")
	insertGeoIPFlow(t, db, start.Add(2*time.Minute), "8.8.8.8", "4.4.4.4", "value", "error", "Keep City", "")
	insertGeoIPFlow(t, db, start.Add(3*time.Minute), "192.168.0.1", "10.0.0.1", "not_configured", "skipped", "", "")
	insertGeoIPFlow(t, db, outside, "8.8.8.8", "1.1.1.1", "not_configured", "not_configured", "", "")

	window := ASNBackfillWindow{Start: start, End: end}
	all, err := q.GeoIPBackfillAddrs(context.Background(), window, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	addrs := all.Addrs
	if len(addrs) != 4 || addrs[0] != "1.1.1.1" || addrs[1] != "192.168.0.1" || addrs[2] != "4.4.4.4" || addrs[3] != "8.8.8.8" || all.NextCursor != "" {
		t.Fatal(all)
	}
	first, err := q.GeoIPBackfillAddrs(context.Background(), window, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Addrs) != 2 || first.Addrs[0] != "1.1.1.1" || first.Addrs[1] != "192.168.0.1" || first.NextCursor != "192.168.0.1" {
		t.Fatal(first)
	}
	second, err := q.GeoIPBackfillAddrs(context.Background(), window, first.NextCursor, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Addrs) != 2 || second.Addrs[0] != "4.4.4.4" || second.Addrs[1] != "8.8.8.8" || second.NextCursor != "" {
		t.Fatal(second)
	}
	if _, err := q.GeoIPBackfillAddrs(context.Background(), ASNBackfillWindow{Start: end, End: start}, "", 0); !errors.Is(err, ErrBadFilter) {
		t.Fatal(err)
	}
	if _, err := q.GeoIPBackfillAddrs(context.Background(), window, "", 501); !errors.Is(err, ErrBadFilter) {
		t.Fatal(err)
	}

	lat, lon := 37.4, -122.1
	fills := []GeoIPFill{
		{Addr: "8.8.8.8", Outcome: "value", Country: "US", Region: "California", City: "Mountain View", Lat: &lat, Lon: &lon},
		{Addr: "1.1.1.1", Outcome: "value", Country: "AU", City: "Sydney"},
		{Addr: "4.4.4.4", Outcome: "no_data"},
		{Addr: "192.168.0.1", Outcome: "skipped"},
	}
	stats, err := db.ApplyGeoIPBackfill(context.Background(), window, fills)
	if err != nil {
		t.Fatal(err)
	}
	if stats.SrcRows != 2 || stats.DstRows != 2 {
		t.Fatalf("stats %+v", stats)
	}
	assertGeoIP(t, db, start.Add(time.Minute), "8.8.8.8", "value", "Mountain View", true)
	assertGeoIP(t, db, start.Add(time.Minute), "1.1.1.1", "value", "Sydney", false)
	assertGeoIP(t, db, start.Add(2*time.Minute), "8.8.8.8", "value", "Keep City", true)
	assertGeoIP(t, db, start.Add(2*time.Minute), "4.4.4.4", "no_data", "", false)
	assertGeoIP(t, db, start.Add(3*time.Minute), "192.168.0.1", "skipped", "", true)
	assertGeoIP(t, db, outside, "8.8.8.8", "not_configured", "", true)

	page, err := q.Flows(context.Background(), Filter{Start: start, End: end, TZ: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	var sawKeep bool
	for _, row := range page.Flows {
		if row.Src == "8.8.8.8" && row.SrcCity == "Keep City" {
			sawKeep = true
		}
		if row.Src == "8.8.8.8" && row.SrcCity == "Mountain View" && (row.SrcLat == nil || *row.SrcLat != 37.4) {
			t.Fatal(row)
		}
	}
	if !sawKeep {
		t.Fatal("kept value missing from the flow page")
	}

	if _, err := db.ApplyGeoIPBackfill(context.Background(), window, []GeoIPFill{{Addr: "", Outcome: "no_data"}}); err == nil {
		t.Fatal("empty address")
	}
	if _, err := db.ApplyGeoIPBackfill(context.Background(), window, []GeoIPFill{{Addr: "1.1.1.1", Outcome: "error"}}); err == nil {
		t.Fatal("bad outcome")
	}
	if _, err := (*DB)(nil).ApplyGeoIPBackfill(context.Background(), window, nil); !errors.Is(err, ErrNilDep) {
		t.Fatal(err)
	}
}

func insertGeoIPFlow(t *testing.T, db *DB, start time.Time, src, dst, srcOut, dstOut, srcCity, dstCity string) {
	t.Helper()
	_, err := db.pool.Exec(`INSERT INTO flows (
		flow_start_ms, flow_end_ms, received_ms, time_source, clock_clamped,
		exporter, domain, version, src, dst, packets, octets,
		counter_semantics, octet_semantics, sampled,
		src_scope, dst_scope,
		src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
		src_city, dst_city
	) VALUES (?,?,?,?,0, '192.0.2.1', 1, 5, ?, ?, 1, 1, 'delta', 'ip', 0,
		'global', 'global', ?, ?, 'not_configured', 'not_configured', 'not_configured', 'not_configured',
		?, ?)`,
		start.UnixMilli(), start.Add(time.Second).UnixMilli(), start.UnixMilli(), "receive",
		src, dst, srcOut, dstOut, nullIfEmpty(srcCity), nullIfEmpty(dstCity))
	if err != nil {
		t.Fatal(err)
	}
}

func assertGeoIP(t *testing.T, db *DB, start time.Time, addr, outcome, city string, src bool) {
	t.Helper()
	col := "dst"
	if src {
		col = "src"
	}
	var gotOut string
	var gotCity sql.NullString
	err := db.pool.QueryRow(`SELECT `+col+`_geo_outcome, `+col+`_city FROM flows WHERE flow_start_ms = ? AND `+col+` = ?`,
		start.UnixMilli(), addr).Scan(&gotOut, &gotCity)
	if err != nil {
		t.Fatal(err)
	}
	if gotOut != outcome || gotCity.String != city {
		t.Fatalf("%s %s: %s %q", col, addr, gotOut, gotCity.String)
	}
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func TestGeoIPBackfillNoDataIdempotent(t *testing.T) {
	db := openQueryDB(t, 6*time.Hour)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	insertGeoIPFlow(t, db, now, "1.1.1.1", "8.8.8.8", "no_data", "no_data", "", "")
	window := ASNBackfillWindow{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}
	stats, err := db.ApplyGeoIPBackfill(ctx, window, []GeoIPFill{
		{Addr: "1.1.1.1", Outcome: "no_data"},
		{Addr: "8.8.8.8", Outcome: "no_data"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.SrcRows != 0 || stats.DstRows != 0 {
		t.Fatalf("unchanged no_data rows reported as updated: %+v", stats)
	}
}

func TestDBCloseDoesNotPanicOnLaterCalls(t *testing.T) {
	db := openQueryDB(t, 6*time.Hour)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.OAuthSecretOK(context.Background(), "a", "b"); err == nil {
		t.Fatal("expected error after Close")
	}
}

func TestASNsFlowsDoesNotLeakPeerASN(t *testing.T) {
	db := openQueryDB(t, 6*time.Hour)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	_, err := db.pool.ExecContext(ctx, `INSERT INTO flows(
		flow_start_ms, flow_end_ms, received_ms, time_source, clock_clamped,
		exporter, domain, version, src, dst, dst_port, packets, octets,
		counter_semantics, octet_semantics, sampled,
		src_scope, dst_scope, src_geo_outcome, dst_geo_outcome,
		src_asn_outcome, src_asn, dst_asn_outcome, dst_asn,
		src_rep_outcome, dst_rep_outcome
	) VALUES (?,?,?,?,0, ?,?,?,?,?,?,?,?, 'delta','ip',0, 'global','global','no_data','no_data', 'value',?, 'value',?, 'not_configured','not_configured')`,
		now.UnixMilli(), now.UnixMilli(), now.UnixMilli(), "receive",
		"192.0.2.1", 0, 5, "1.1.1.1", "8.8.8.8", 443, 5, 500, 64500, 64501,
	)
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	asn := uint32(64500)
	port := uint16(443)
	res, err := q.ASNs(ctx, Filter{
		Start: now.Add(-time.Minute),
		End:   now.Add(time.Minute),
		ASN:   &asn,
		Port:  &port,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0].ASN != 64500 {
		t.Fatalf("expected only ASN 64500, got %+v", res.Rows)
	}
}
