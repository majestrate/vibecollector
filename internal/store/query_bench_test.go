package store

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
)

func seedBenchFlows(b *testing.B, rows int) (*DB, *Query, time.Time, time.Time) {
	b.Helper()
	db, err := Open(config.DB{
		Path:         filepath.Join(b.TempDir(), "bench.db"),
		BusyTimeout:  5 * time.Second,
		RawRetention: 24 * time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	q, err := NewQuery(db)
	if err != nil {
		b.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Hour)
	ctx := context.Background()
	tx, err := db.pool.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO flows (
		flow_start_ms, flow_end_ms, received_ms, time_source, clock_clamped,
		exporter, domain, version, src, dst, src_port, dst_port, ip_proto,
		packets, octets, counter_semantics, octet_semantics, sampled,
		src_scope, dst_scope, src_geo_outcome, dst_geo_outcome,
		src_asn_outcome, dst_asn_outcome, src_rep_outcome, dst_rep_outcome,
		src_country, dst_country, src_city, dst_city, src_region, dst_region,
		src_asn, dst_asn, src_rep_category, dst_rep_category
	) VALUES (?,?,?,?,0, ?,?,9, ?,?,?,?,6, ?,?,'delta','ip',?, 'global','global','value','value', 'value','value',?,?, ?,?,?,?,?,?, ?,?,?,?)`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	countries := []string{"US", "DE", "JP", "GB", "FR", "CA", "NL", "AU"}
	cities := []string{"Ashburn", "Frankfurt", "Tokyo", "London", "Paris", "Toronto", "Amsterdam", "Sydney"}
	for i := 0; i < rows; i++ {
		ts := base.Add(time.Duration(i) * 10 * time.Millisecond).UnixMilli()
		src := fmt.Sprintf("198.51.100.%d", i%250)
		dst := fmt.Sprintf("203.0.113.%d", (i*7)%250)
		c1 := i % len(countries)
		c2 := (i + 3) % len(countries)
		repOut := "no_data"
		var repCat any
		if i%500 == 0 {
			repOut = "value"
			repCat = "scanner"
		}
		sampled := 0
		if i%20 == 0 {
			sampled = 1
		}
		if _, err := stmt.ExecContext(ctx,
			ts, ts+500, ts, "receive",
			"192.0.2.1", 1,
			src, dst, 10000+(i%50000), 443-(i%4),
			1+i%100, 64+i%1500, sampled,
			repOut, "no_data",
			countries[c1], countries[c2], cities[c1], cities[c2], "R1", "R2",
			64500+c1, 64500+c2, repCat, nil,
		); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return db, q, base.Add(-time.Minute), base.Add(time.Hour)
}

func BenchmarkQueryFlows(b *testing.B) {
	db, q, start, end := seedBenchFlows(b, 50000)
	defer db.Close()
	ctx := context.Background()
	cc := "DE"
	city := "Frankfurt"
	port := uint16(443)
	asn := uint32(64501)
	rep := "scanner"
	sampled := true
	cases := []struct {
		name string
		f    Filter
	}{
		{"unfiltered", Filter{Start: start, End: end, Limit: 50}},
		{"country", Filter{Start: start, End: end, Country: &cc, Limit: 50}},
		{"city", Filter{Start: start, End: end, City: &city, Limit: 50}},
		{"port", Filter{Start: start, End: end, Port: &port, Limit: 50}},
		{"asn", Filter{Start: start, End: end, ASN: &asn, Limit: 50}},
		{"reputation", Filter{Start: start, End: end, Reputation: &rep, Limit: 50}},
		{"sampled", Filter{Start: start, End: end, Sampled: &sampled, Limit: 50}},
		{"src", Filter{Start: start, End: end, Src: addrPtr("198.51.100.42"), Limit: 50}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := q.Flows(ctx, tc.f); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func addrPtr(s string) *netip.Addr {
	a := netip.MustParseAddr(s)
	return &a
}
