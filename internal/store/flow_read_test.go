package store

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFlowReadVariants(t *testing.T) {
	db := openQueryDB(t, time.Hour)
	now := time.Now().UTC().Truncate(time.Millisecond)
	insertReadFlow(t, db, now, "192.0.2.10", "192.0.2.20", 12345, 443, 6, "US", "DE", 64500, 64501)
	insertReadFlow(t, db, now, "192.0.2.11", "192.0.2.21", 23456, 80, 17, "FR", "US", 64502, 64500)

	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	start, end := now.Add(-time.Minute), now.Add(time.Minute)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("192.0.2.20")
	exporter := netip.MustParseAddr("192.0.2.1")
	port := uint16(443)
	srcPort := uint16(12345)
	dstPort := uint16(443)
	proto := uint8(6)
	country := "US"
	city := "Berlin"
	region := "BE"
	minLat, maxLat := 52.0, 53.0
	minLon, maxLon := 13.0, 14.0
	asn := uint32(64500)
	sampled := false

	cases := []Filter{
		{Start: start, End: end, TZ: "UTC", Src: &src},
		{Start: start, End: end, TZ: "UTC", Dst: &dst},
		{Start: start, End: end, TZ: "UTC", Exporter: &exporter},
		{Start: start, End: end, TZ: "UTC", Port: &port},
		{Start: start, End: end, TZ: "UTC", SrcPort: &srcPort},
		{Start: start, End: end, TZ: "UTC", DstPort: &dstPort},
		{Start: start, End: end, TZ: "UTC", Proto: &proto},
		{Start: start, End: end, TZ: "UTC", Country: &country},
		{Start: start, End: end, TZ: "UTC", City: &city},
		{Start: start, End: end, TZ: "UTC", Region: &region},
		{Start: start, End: end, TZ: "UTC", MinLat: &minLat, MaxLat: &maxLat, MinLon: &minLon, MaxLon: &maxLon},
		{Start: start, End: end, TZ: "UTC", ASN: &asn},
		{Start: start, End: end, TZ: "UTC", Sampled: &sampled},
	}
	for _, f := range cases {
		page, err := q.Flows(context.Background(), f)
		if err != nil {
			t.Fatalf("flows %+v: %v", f, err)
		}
		if len(page.Flows) == 0 {
			t.Fatalf("flows %+v: no rows", f)
		}
		if _, err := q.Timeseries(context.Background(), f); err != nil {
			t.Fatalf("timeseries %+v: %v", f, err)
		}
		tf := f
		tf.By = "src"
		if _, err := q.Talkers(context.Background(), tf); err != nil {
			t.Fatalf("talkers %+v: %v", f, err)
		}
		if _, err := q.ASNs(context.Background(), f); err != nil {
			t.Fatalf("asns %+v: %v", f, err)
		}
		if _, err := q.Reputation(context.Background(), f); err != nil {
			t.Fatalf("reputation %+v: %v", f, err)
		}
		if _, err := q.Geo(context.Background(), f); err != nil {
			t.Fatalf("geo %+v: %v", f, err)
		}
	}

	text := db.stmtText[db.stmts.listFlowsReads["_src"]]
	rows, err := db.pool.Query("EXPLAIN QUERY PLAN "+text,
		start.UnixMilli(), end.UnixMilli(), src.String(),
		"", "",
		-1, -1, -1,
		-1, -1,
		-1, -1,
		0, 0, 0, 0,
		"", "",
		"", "", "",
		-1, -1, -1, -1, -1,
		"", 0, "", "", 0, "", "",
		"", "", "",
		"", "", "",
		0,
		0, 0.0, 0, 0.0, 0, 0.0, 0, 0.0,
		0, 0.0, 0, 0.0, 0, 0.0, 0, 0.0,
		-1, -1,
		0, int64(0), int64(0), int64(0),
		10,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
		plan.WriteByte('\n')
	}
	if !strings.Contains(plan.String(), "idx_flows_src") {
		t.Fatalf("src plan =\n%s", plan.String())
	}
}

func insertReadFlow(t *testing.T, db *DB, start time.Time, src, dst string, srcPort, dstPort, proto int, srcCountry, dstCountry string, srcASN, dstASN int) {
	t.Helper()
	ms := start.UnixMilli()
	_, err := db.pool.Exec(`INSERT INTO flows (
		flow_start_ms, flow_end_ms, received_ms, time_source, exporter, domain, version,
		src, dst, src_port, dst_port, ip_proto, packets, octets, counter_semantics, octet_semantics,
		sampled, src_scope, dst_scope,
		src_geo_outcome, dst_geo_outcome, src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
		src_country, dst_country, src_city, dst_city, src_region, dst_region,
		src_lat, src_lon, dst_lat, dst_lon,
		src_asn, src_asn_name, dst_asn, dst_asn_name
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ms, ms+1000, ms, "receive", "192.0.2.1", 0, 5,
		src, dst, srcPort, dstPort, proto, 1, 100, "delta", "ip",
		0, "global", "global",
		"value", "value", "value", "value", "not_configured", "not_configured",
		srcCountry, dstCountry, cityOf(srcCountry), cityOf(dstCountry), regionOf(srcCountry), regionOf(dstCountry),
		latOf(srcCountry), lonOf(srcCountry), latOf(dstCountry), lonOf(dstCountry),
		srcASN, "AS", dstASN, "AS",
	)
	if err != nil {
		t.Fatal(err)
	}
}

func cityOf(country string) string {
	if country == "DE" {
		return "Berlin"
	}
	return "Testville"
}

func regionOf(country string) string {
	if country == "DE" {
		return "BE"
	}
	return "TS"
}

func latOf(country string) float64 {
	if country == "DE" {
		return 52.5
	}
	return 40.0
}

func lonOf(country string) float64 {
	if country == "DE" {
		return 13.4
	}
	return -74.0
}
