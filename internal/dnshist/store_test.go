package dnshist

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	_ "modernc.org/sqlite"
)

func TestStoreQueryAndCIDR(t *testing.T) {
	db, err := Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns.db"), Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	qmsg, err := Parse(encodeQuery(7, "example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	rmsg, err := Parse(encodeResponse(7, "example.com", 1, netip.MustParseAddr("192.0.2.10")))
	if err != nil {
		t.Fatal(err)
	}
	aaaa, err := Parse(encodeResponse(8, "example.com", 28, netip.MustParseAddr("2001:db8::10")))
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("127.0.0.1")
	server := netip.MustParseAddr("127.0.0.53")
	if err := db.Write(ctx, Event{Time: now, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 54321, Dst: server, DstPort: 53, Message: &qmsg}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, Event{Time: now.Add(time.Millisecond), Iface: "lo", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 54321, Message: &rmsg}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, Event{Time: now.Add(2 * time.Millisecond), Iface: "lo", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 54321, Message: &aaaa}); err != nil {
		t.Fatal(err)
	}
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	rg := Range{Start: now.Add(-time.Minute), End: now.Add(time.Minute), TZ: "UTC"}
	page, err := q.Messages(ctx, MessageFilter{Range: rg, Name: "example.com", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 3 {
		t.Fatalf("messages %d", len(page.Messages))
	}
	var paired bool
	for _, row := range page.Messages {
		if row.QR == "response" && row.QueryMessageID != nil {
			paired = true
		}
	}
	if !paired {
		t.Fatal("response was not paired")
	}
	addrs, err := q.Addrs(ctx, AddrFilter{Range: rg, Prefix: netip.MustParsePrefix("192.0.2.0/24"), Section: "answer", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs.Addrs) != 1 || addrs.Addrs[0].Addr != "192.0.2.10" || addrs.Addrs[0].RType != "A" {
		t.Fatalf("%+v", addrs)
	}
	v6, err := q.Addrs(ctx, AddrFilter{Range: rg, Prefix: netip.MustParsePrefix("2001:db8::/32"), Section: "answer", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(v6.Addrs) != 1 || v6.Addrs[0].Addr != "2001:db8::10" {
		t.Fatalf("%+v", v6)
	}
	first, err := q.Messages(ctx, MessageFilter{Range: rg, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Messages) != 2 || first.NextCursor == "" {
		t.Fatalf("first page %+v", first)
	}
	second, err := q.Messages(ctx, MessageFilter{Range: rg, Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Messages) != 1 || second.NextCursor != "" {
		t.Fatalf("second page %+v", second)
	}
	if second.Messages[0].ID == first.Messages[0].ID || second.Messages[0].ID == first.Messages[1].ID {
		t.Fatalf("cursor repeated a row: %+v then %+v", first.Messages, second.Messages)
	}
	if _, err := q.Messages(ctx, MessageFilter{Range: rg, Limit: 2, Cursor: "nope"}); err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func TestQueryNamesUseTypeNumber(t *testing.T) {
	db, err := Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns.db"), Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 18, 37, 0, 0, time.UTC)
	msg, err := Parse(encodeQuery(11, "cursor.sh", 43))
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("127.0.0.1")
	server := netip.MustParseAddr("127.0.0.53")
	if err := db.Write(ctx, Event{Time: now, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 54321, Dst: server, DstPort: 53, Message: &msg}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.pool.ExecContext(ctx, `UPDATE dns_question SET qtype_name = '43'`); err != nil {
		t.Fatal(err)
	}
	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	rg := Range{Start: now.Add(-time.Minute), End: now.Add(time.Minute), TZ: "UTC"}
	names, err := q.Names(ctx, rg, nil, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name != "cursor.sh." || names[0].QType != "DS" {
		t.Fatalf("%+v", names)
	}
	page, err := q.Messages(ctx, MessageFilter{Range: rg, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 || page.Messages[0].QType != "DS" {
		t.Fatalf("%+v", page.Messages)
	}
	detail, ok, err := q.Message(ctx, page.Messages[0].ID, false)
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	if len(detail.Questions) != 1 || detail.Questions[0].QType != "DS" {
		t.Fatalf("%+v", detail.Questions)
	}
	hist, err := q.NameHistory(ctx, rg, "cursor.sh", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 1 || hist[0].QType != "DS" {
		t.Fatalf("%+v", hist)
	}
}

func TestDecodeUDPFrame(t *testing.T) {
	dns := encodeQuery(9, "example.com", 1)
	pkt := ipv4UDP(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.53"), 40000, 53, dns)
	evs := NewDecoder().Decode(time.Now().UTC(), "lo", etherIPv4, pkt)
	if len(evs) != 1 || evs[0].Message == nil || evs[0].Message.Questions[0].Name != "example.com." {
		t.Fatalf("%+v", evs)
	}
}

func TestOpenAdoptsLegacySchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-dns.db")
	pool, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(`CREATE TABLE IF NOT EXISTS capture_session (
		id INTEGER PRIMARY KEY,
		started_at TEXT NOT NULL,
		ended_at TEXT,
		filter TEXT NOT NULL DEFAULT 'port 53',
		snaplen INTEGER NOT NULL DEFAULT 0,
		packets_captured INTEGER NOT NULL DEFAULT 0,
		packets_dropped INTEGER NOT NULL DEFAULT 0,
		parse_failures INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS dns_message (
		id INTEGER PRIMARY KEY,
		session_id INTEGER NOT NULL REFERENCES capture_session(id),
		ts TEXT NOT NULL,
		iface TEXT NOT NULL,
		ip_version INTEGER NOT NULL,
		proto TEXT NOT NULL,
		src_addr TEXT NOT NULL,
		src_port INTEGER NOT NULL,
		dst_addr TEXT NOT NULL,
		dst_port INTEGER NOT NULL,
		dns_id INTEGER NOT NULL,
		qr INTEGER NOT NULL,
		opcode INTEGER NOT NULL,
		rcode INTEGER,
		aa INTEGER NOT NULL DEFAULT 0,
		tc INTEGER NOT NULL DEFAULT 0,
		rd INTEGER NOT NULL DEFAULT 0,
		ra INTEGER NOT NULL DEFAULT 0,
		ad INTEGER NOT NULL DEFAULT 0,
		cd INTEGER NOT NULL DEFAULT 0,
		qdcount INTEGER NOT NULL,
		ancount INTEGER NOT NULL,
		nscount INTEGER NOT NULL,
		arcount INTEGER NOT NULL,
		edns_udp_size INTEGER,
		dnssec_ok INTEGER,
		query_message_id INTEGER REFERENCES dns_message(id),
		payload BLOB
	);
	CREATE TABLE IF NOT EXISTS dns_question (
		id INTEGER PRIMARY KEY,
		message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		qtype INTEGER NOT NULL,
		qtype_name TEXT NOT NULL,
		qclass INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS dns_record (
		id INTEGER PRIMARY KEY,
		message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
		section TEXT NOT NULL,
		name TEXT NOT NULL,
		rtype INTEGER NOT NULL,
		rtype_name TEXT NOT NULL,
		rclass INTEGER NOT NULL,
		ttl INTEGER NOT NULL,
		rdata TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS dns_addr (
		id INTEGER PRIMARY KEY,
		record_id INTEGER NOT NULL UNIQUE REFERENCES dns_record(id) ON DELETE CASCADE,
		message_id INTEGER NOT NULL REFERENCES dns_message(id) ON DELETE CASCADE,
		section TEXT NOT NULL,
		name TEXT NOT NULL,
		rtype INTEGER NOT NULL,
		family INTEGER NOT NULL,
		addr TEXT NOT NULL,
		addr_blob BLOB NOT NULL,
		ttl INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS parse_failure (
		id INTEGER PRIMARY KEY,
		session_id INTEGER NOT NULL REFERENCES capture_session(id),
		ts TEXT NOT NULL,
		iface TEXT NOT NULL,
		proto TEXT,
		src_addr TEXT,
		src_port INTEGER,
		dst_addr TEXT,
		dst_port INTEGER,
		reason TEXT NOT NULL,
		payload BLOB
	);`); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(config.DNS{Database: path, Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int64
	if err := db.pool.QueryRow(`SELECT max(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 4 {
		t.Fatalf("goose version = %d, want 4", version)
	}
	if _, err := db.BeginSession(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOpenLogsMigrationStages(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	path := filepath.Join(t.TempDir(), "dns.db")
	db, err := Open(config.DNS{Database: path, Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		`"msg":"dns migrations"`,
		`"msg":"dns migration applying"`,
		`"source":"001_init.sql"`,
		`"source":"002_read_indexes.sql"`,
		`"msg":"dns migration applied"`,
		`"msg":"dns optimize starting"`,
		`"msg":"dns optimize finished"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in logs:\n%s", want, got)
		}
	}

	buf.Reset()
	db, err = Open(config.DNS{Database: path, Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got = buf.String()
	if !strings.Contains(got, `"msg":"dns migrations"`) || !strings.Contains(got, `"current":4`) || !strings.Contains(got, `"target":4`) {
		t.Fatalf("reopen logs:\n%s", got)
	}
	if strings.Contains(got, `"msg":"dns migration applying"`) {
		t.Fatalf("reopen applied a migration:\n%s", got)
	}
	if !strings.Contains(got, `"msg":"dns optimize starting"`) || !strings.Contains(got, `"msg":"dns optimize finished"`) {
		t.Fatalf("reopen optimize logs:\n%s", got)
	}
}

func ipv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	udp[0] = byte(sport >> 8)
	udp[1] = byte(sport)
	udp[2] = byte(dport >> 8)
	udp[3] = byte(dport)
	ulen := 8 + len(payload)
	udp[4] = byte(ulen >> 8)
	udp[5] = byte(ulen)
	copy(udp[8:], payload)
	ip := make([]byte, 20+len(udp))
	ip[0] = 0x45
	total := 20 + len(udp)
	ip[2] = byte(total >> 8)
	ip[3] = byte(total)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], src.AsSlice())
	copy(ip[16:20], dst.AsSlice())
	copy(ip[20:], udp)
	return ip
}

func TestSubsecondRangeOrderSweepAndSuffix(t *testing.T) {
	db, err := Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns.db"), Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("127.0.0.1")
	server := netip.MustParseAddr("127.0.0.53")

	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	inRangeSubsec := start.Add(500 * time.Millisecond)
	afterEndSubsec := end.Add(500 * time.Millisecond)

	q1, err := Parse(encodeQuery(10, "www.example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	r1, err := Parse(encodeResponse(10, "www.example.com", 1, netip.MustParseAddr("93.184.216.34")))
	if err != nil {
		t.Fatal(err)
	}
	q2, err := Parse(encodeQuery(11, "outside.example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	qRoot, err := Parse(encodeQuery(12, ".", 2))
	if err != nil {
		t.Fatal(err)
	}

	// Write query before retention cutoff and paired response after cutoff to test Sweep FK handling.
	if err := db.Write(ctx, Event{Time: inRangeSubsec, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 40000, Dst: server, DstPort: 53, Message: &q1}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, Event{Time: inRangeSubsec.Add(2 * time.Second), Iface: "lo", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 40000, Message: &r1}); err != nil {
		t.Fatal(err)
	}
	// Stale query >5s old should NOT pair.
	q3, _ := Parse(encodeQuery(13, "stale.example.com", 1))
	r3, _ := Parse(encodeResponse(13, "stale.example.com", 1, netip.MustParseAddr("93.184.216.35")))
	if err := db.Write(ctx, Event{Time: inRangeSubsec, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 40001, Dst: server, DstPort: 53, Message: &q3}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, Event{Time: inRangeSubsec.Add(10 * time.Second), Iface: "lo", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 40001, Message: &r3}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, Event{Time: inRangeSubsec.Add(1 * time.Second), Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 40002, Dst: server, DstPort: 53, Message: &qRoot}); err != nil {
		t.Fatal(err)
	}
	// Event at end + 500ms must be excluded from [start, end).
	if err := db.Write(ctx, Event{Time: afterEndSubsec, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 40003, Dst: server, DstPort: 53, Message: &q2}); err != nil {
		t.Fatal(err)
	}

	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	// Subsecond range check: all 5 in-range events included, afterEndSubsec excluded.
	page, err := q.Messages(ctx, MessageFilter{Range: Range{Start: start, End: end}, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 5 {
		t.Fatalf("want 5 in-range messages, got %d", len(page.Messages))
	}
	// Check r3 was NOT paired (>5s window).
	for _, m := range page.Messages {
		if m.DNSID == 13 && m.QR == "response" && m.QueryMessageID != nil {
			t.Fatalf("response 10s later should not have paired: %+v", m)
		}
	}
	// Suffix filter ".example.com" matches www.example.com. and stale.example.com.
	suf, err := q.Messages(ctx, MessageFilter{Range: Range{Start: start, End: end}, Name: ".example.com", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(suf.Messages) != 4 {
		t.Fatalf("suffix .example.com want 4, got %d", len(suf.Messages))
	}
	// Root filter "." matches only root query, not everything.
	root, err := q.Messages(ctx, MessageFilter{Range: Range{Start: start, End: end}, Name: ".", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(root.Messages) != 1 || root.Messages[0].QName != "." {
		t.Fatalf("root filter want 1, got %+v", root.Messages)
	}
	// Sweep straddling paired query (inRangeSubsec) and response (inRangeSubsec+2s) succeeds without FK error.
	if err := db.Sweep(ctx, inRangeSubsec.Add(time.Hour+time.Second)); err != nil {
		t.Fatalf("Sweep across straddling pair failed: %v", err)
	}
}

func TestWriteBatchPairsWithinAndAcrossBatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns-batch.db")
	db, err := Open(config.DNS{Database: path, Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("192.0.2.53")

	q1, err := Parse(encodeQuery(101, "same-batch.example", 1))
	if err != nil {
		t.Fatal(err)
	}
	r1, err := Parse(encodeResponse(101, "same-batch.example", 1, netip.MustParseAddr("198.51.100.1")))
	if err != nil {
		t.Fatal(err)
	}
	q2, err := Parse(encodeQuery(102, "cross-batch.example", 1))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Parse(encodeResponse(102, "cross-batch.example", 1, netip.MustParseAddr("198.51.100.2")))
	if err != nil {
		t.Fatal(err)
	}
	q3, err := Parse(encodeQuery(103, "rollback.example", 1))
	if err != nil {
		t.Fatal(err)
	}

	batch1 := []Event{
		{Time: now, Iface: "lan0", IPVer: 4, Proto: "udp", Src: client, SrcPort: 50001, Dst: server, DstPort: 53, Message: &q1},
		{Time: now.Add(5 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 50001, Message: &r1},
		{Time: now.Add(10 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: client, SrcPort: 50002, Dst: server, DstPort: 53, Message: &q2},
		{Time: now.Add(15 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: client, SrcPort: 50003, Dst: server, DstPort: 53, Failure: "short header", Raw: []byte{1, 2, 3}},
	}
	if err := db.WriteBatch(ctx, batch1); err != nil {
		t.Fatalf("batch1: %v", err)
	}
	if len(db.pending) != 1 {
		t.Fatalf("pending after batch1 = %d, want 1 (only q2)", len(db.pending))
	}

	// A canceled batch must roll back without consuming q2 or remembering q3.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := db.WriteBatch(canceled, []Event{
		{Time: now.Add(20 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 50002, Message: &r2},
		{Time: now.Add(25 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: client, SrcPort: 50004, Dst: server, DstPort: 53, Message: &q3},
	}); err == nil {
		t.Fatal("expected canceled batch to fail")
	}
	if len(db.pending) != 1 {
		t.Fatalf("pending after failed batch = %d, want 1 (q2 preserved)", len(db.pending))
	}

	// Second batch pairs r2 with q2 across batches.
	if err := db.WriteBatch(ctx, []Event{
		{Time: now.Add(30 * time.Millisecond), Iface: "lan0", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 50002, Message: &r2},
	}); err != nil {
		t.Fatalf("batch2: %v", err)
	}
	if len(db.pending) != 0 {
		t.Fatalf("pending after batch2 = %d, want 0", len(db.pending))
	}

	q, err := NewQuery(db)
	if err != nil {
		t.Fatal(err)
	}
	rg := Range{Start: now.Add(-time.Minute), End: now.Add(time.Minute), TZ: "UTC"}
	page, err := q.Messages(ctx, MessageFilter{Range: rg, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 4 {
		t.Fatalf("messages = %d, want 4", len(page.Messages))
	}
	paired := map[int]bool{}
	for _, m := range page.Messages {
		if m.QR == "response" && m.QueryMessageID != nil {
			paired[m.DNSID] = true
		}
	}
	if !paired[101] || !paired[102] {
		t.Fatalf("expected both same-batch (101) and cross-batch (102) responses to pair, got %+v", paired)
	}
	fails, err := q.Failures(ctx, rg, "", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(fails.Failures) != 1 || fails.Failures[0].Reason != "short header" {
		t.Fatalf("failures = %+v", fails)
	}

	if err := db.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	if info, err := os.Stat(path + "-wal"); err == nil && info.Size() != 0 {
		t.Fatalf("wal size after Checkpoint(TRUNCATE) = %d, want 0", info.Size())
	}
}

func TestDNSPragmasTempFileAndBoundedCache(t *testing.T) {
	db, err := Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns-pragmas.db"), Retention: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if db.maxOpen != 4 || db.maxIdle != 1 {
		t.Fatalf("pool limits = (%d, %d), want (4, 1)", db.maxOpen, db.maxIdle)
	}

	ctx := context.Background()
	c1, err := db.pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := db.pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	for i, conn := range []*sql.Conn{c1, c2} {
		var tempStore, cacheSize, walAuto int
		if err := conn.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&tempStore); err != nil {
			t.Fatalf("conn %d temp_store: %v", i, err)
		}
		if err := conn.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil {
			t.Fatalf("conn %d cache_size: %v", i, err)
		}
		if err := conn.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&walAuto); err != nil {
			t.Fatalf("conn %d wal_autocheckpoint: %v", i, err)
		}
		if tempStore != 1 {
			t.Fatalf("conn %d temp_store = %d, want 1 (FILE)", i, tempStore)
		}
		if cacheSize != -16000 {
			t.Fatalf("conn %d cache_size = %d, want -16000", i, cacheSize)
		}
		if walAuto != 1000 {
			t.Fatalf("conn %d wal_autocheckpoint = %d, want 1000", i, walAuto)
		}
	}
}
