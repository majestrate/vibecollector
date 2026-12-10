package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestASNBackfill(t *testing.T) {
	db := openQueryDB(t, 6*time.Hour)
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Minute).Add(-30 * time.Minute)
	end := start.Add(time.Hour)
	outside := start.Add(-2 * time.Hour)
	insertASNFlow(t, db, start.Add(time.Minute), "8.8.8.8", "1.1.1.1", "not_configured", "no_data", sql.NullInt64{}, sql.NullString{}, sql.NullInt64{}, sql.NullString{})
	insertASNFlow(t, db, start.Add(2*time.Minute), "8.8.8.8", "4.4.4.4", "value", "error", sql.NullInt64{Int64: 999, Valid: true}, sql.NullString{String: "KEEP", Valid: true}, sql.NullInt64{}, sql.NullString{})
	insertASNFlow(t, db, start.Add(3*time.Minute), "192.168.0.1", "10.0.0.1", "not_configured", "skipped", sql.NullInt64{}, sql.NullString{}, sql.NullInt64{}, sql.NullString{})
	insertASNFlow(t, db, outside, "8.8.8.8", "1.1.1.1", "not_configured", "not_configured", sql.NullInt64{}, sql.NullString{}, sql.NullInt64{}, sql.NullString{})

	window := ASNBackfillWindow{Start: start, End: end}
	addrs, err := q.ASNBackfillAddrs(context.Background(), window)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 4 || addrs[0] != "1.1.1.1" || addrs[1] != "192.168.0.1" || addrs[2] != "4.4.4.4" || addrs[3] != "8.8.8.8" {
		t.Fatal(addrs)
	}
	if _, err := q.ASNBackfillAddrs(context.Background(), ASNBackfillWindow{Start: end, End: start}); !errors.Is(err, ErrBadFilter) {
		t.Fatal(err)
	}

	fills := []ASNFill{
		{Addr: "8.8.8.8", Outcome: "value", Number: 15169, Name: "GOOGLE"},
		{Addr: "1.1.1.1", Outcome: "value", Number: 13335, Name: "CLOUDFLARENET"},
		{Addr: "4.4.4.4", Outcome: "no_data"},
		{Addr: "192.168.0.1", Outcome: "skipped"},
	}
	stats, err := db.ApplyASNBackfill(context.Background(), window, fills)
	if err != nil {
		t.Fatal(err)
	}
	if stats.SrcRows != 2 || stats.DstRows != 2 {
		t.Fatalf("stats %+v", stats)
	}
	assertASN(t, db, start.Add(time.Minute), "8.8.8.8", "value", 15169, "GOOGLE", true)
	assertASN(t, db, start.Add(time.Minute), "1.1.1.1", "value", 13335, "CLOUDFLARENET", false)
	assertASN(t, db, start.Add(2*time.Minute), "8.8.8.8", "value", 999, "KEEP", true)
	assertASN(t, db, start.Add(2*time.Minute), "4.4.4.4", "no_data", 0, "", false)
	assertASN(t, db, start.Add(3*time.Minute), "192.168.0.1", "skipped", 0, "", true)
	assertASN(t, db, start.Add(3*time.Minute), "10.0.0.1", "skipped", 0, "", false)
	assertASN(t, db, outside, "8.8.8.8", "not_configured", 0, "", true)

	var name string
	if err := db.pool.QueryRow(`SELECT name FROM asn_names WHERE asn = 15169`).Scan(&name); err != nil || name != "GOOGLE" {
		t.Fatal(err, name)
	}
	page, err := q.Flows(context.Background(), Filter{Start: start, End: end, TZ: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	var sawKeep bool
	for _, row := range page.Flows {
		if row.Src == "8.8.8.8" && row.SrcASN == "value" && row.SrcASNNumber != nil && *row.SrcASNNumber == 999 {
			if row.SrcASNName != "KEEP" {
				t.Fatal(row.SrcASNName)
			}
			sawKeep = true
		}
		if row.SrcASN != "value" && row.SrcASNNumber != nil {
			t.Fatal(row.Src, row.SrcASN, row.SrcASNNumber)
		}
	}
	if !sawKeep {
		t.Fatal("kept value missing from the flow page")
	}

	all, err := q.ASNBackfillAddrs(context.Background(), ASNBackfillWindow{Unbounded: true})
	if err != nil {
		t.Fatal(err)
	}
	// 4.4.4.4 stays a candidate: a stored miss is no_data, and no_data is looked up again.
	if len(all) != 3 || all[0] != "1.1.1.1" || all[1] != "4.4.4.4" || all[2] != "8.8.8.8" {
		t.Fatal(all)
	}
	same, err := db.ApplyASNBackfill(context.Background(), window, []ASNFill{{Addr: "4.4.4.4", Outcome: "no_data"}})
	if err != nil || same != (ASNBackfillStats{}) {
		t.Fatal(err, same)
	}
	stats, err = db.ApplyASNBackfill(context.Background(), ASNBackfillWindow{Unbounded: true}, fills[:2])
	if err != nil {
		t.Fatal(err)
	}
	if stats.SrcRows != 1 || stats.DstRows != 1 {
		t.Fatalf("unbounded %+v", stats)
	}
	assertASN(t, db, outside, "8.8.8.8", "value", 15169, "GOOGLE", true)

	if _, err := db.ApplyASNBackfill(context.Background(), window, []ASNFill{{Addr: "", Outcome: "no_data"}}); err == nil {
		t.Fatal("empty address")
	}
	if _, err := db.ApplyASNBackfill(context.Background(), window, []ASNFill{{Addr: "1.1.1.1", Outcome: "error"}}); err == nil {
		t.Fatal("bad outcome")
	}
	dup := []ASNFill{{Addr: "1.1.1.1", Outcome: "no_data"}, {Addr: "1.1.1.1", Outcome: "skipped"}}
	if _, err := db.ApplyASNBackfill(context.Background(), window, dup); err == nil {
		t.Fatal("duplicate")
	}
	if _, err := (*DB)(nil).ApplyASNBackfill(context.Background(), window, nil); !errors.Is(err, ErrNilDep) {
		t.Fatal(err)
	}
	zero, err := db.ApplyASNBackfill(context.Background(), window, nil)
	if err != nil || zero != (ASNBackfillStats{}) {
		t.Fatal(err, zero)
	}
}

func insertASNFlow(t *testing.T, db *DB, start time.Time, src, dst, srcOut, dstOut string, srcASN sql.NullInt64, srcName sql.NullString, dstASN sql.NullInt64, dstName sql.NullString) {
	t.Helper()
	_, err := db.pool.Exec(`INSERT INTO flows (
		flow_start_ms, flow_end_ms, received_ms, time_source, clock_clamped,
		exporter, domain, version, src, dst, packets, octets,
		counter_semantics, octet_semantics, sampled,
		src_scope, dst_scope,
		src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
		src_asn, src_asn_name, dst_asn, dst_asn_name
	) VALUES (?,?,?,?,0, '192.0.2.1', 1, 5, ?, ?, 1, 1, 'delta', 'ip', 0,
		'global', 'global', 'not_configured', 'not_configured', ?, ?, 'not_configured', 'not_configured',
		?, ?, ?, ?)`,
		start.UnixMilli(), start.Add(time.Second).UnixMilli(), start.UnixMilli(), "receive",
		src, dst, srcOut, dstOut, srcASN, srcName, dstASN, dstName)
	if err != nil {
		t.Fatal(err)
	}
}

func assertASN(t *testing.T, db *DB, start time.Time, addr, outcome string, number uint32, name string, src bool) {
	t.Helper()
	col := "dst"
	if src {
		col = "src"
	}
	var gotOut string
	var gotNum sql.NullInt64
	var gotName sql.NullString
	err := db.pool.QueryRow(`SELECT `+col+`_asn_outcome, `+col+`_asn, `+col+`_asn_name FROM flows
		WHERE flow_start_ms = ? AND `+col+` = ?`, start.UnixMilli(), addr).Scan(&gotOut, &gotNum, &gotName)
	if err != nil {
		t.Fatal(addr, err)
	}
	if gotOut != outcome {
		t.Fatalf("%s outcome %s", addr, gotOut)
	}
	if number == 0 {
		if gotNum.Valid || gotName.Valid {
			t.Fatalf("%s number %+v name %+v", addr, gotNum, gotName)
		}
		return
	}
	if !gotNum.Valid || gotNum.Int64 != int64(number) || !gotName.Valid || gotName.String != name {
		t.Fatalf("%s %+v %+v", addr, gotNum, gotName)
	}
}
