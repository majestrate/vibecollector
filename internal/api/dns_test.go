package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/config"
	"github.com/majestrate/vibecollector/internal/dnshist"
)

func TestDNSRoutesAuthAndCIDR(t *testing.T) {
	s, db := newAPI(t, "/api/v1", "s3cret")
	tok := pkceToken(t, s)
	auth := map[string]string{"Authorization": "Bearer " + tok}

	rr := call(s, http.MethodGet, "/api/v1/dns/messages?start=2026-12-27T14:00:00Z&end=2026-12-27T15:00:00Z", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no bearer %d %s", rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/dns/messages?start=2026-12-27T14:00:00Z&end=2026-12-27T15:00:00Z", nil, auth)
	if rr.Code != http.StatusServiceUnavailable || rr.Body.String() != "{\"error\":\"not_configured\"}\n" && rr.Body.String() != "{\"error\":\"not_configured\"}" {
		t.Fatalf("unconfigured %d %s", rr.Code, rr.Body.String())
	}

	hist, err := dnshist.Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns.db"), Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer hist.Close()
	ctx := context.Background()
	if _, err := hist.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	writeDNSPair(t, hist, now)
	q, err := dnshist.NewQuery(hist)
	if err != nil {
		t.Fatal(err)
	}
	s.SetDNS(q)

	win := "start=2026-12-27T14:00:00Z&end=2026-12-27T15:00:00Z"
	rr = call(s, http.MethodGet, "/api/v1/dns/messages?"+win+"&name=example.com", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var list struct {
		Messages []dnshist.MessageRow `json:"messages"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Messages) != 2 {
		t.Fatalf("messages %d %s", len(list.Messages), rr.Body.String())
	}

	rr = call(s, http.MethodGet, "/api/v1/dns/messages?"+win+"&limit=1", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var first struct {
		Messages   []dnshist.MessageRow `json:"messages"`
		NextCursor string               `json:"next_cursor"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Messages) != 1 || first.NextCursor == "" {
		t.Fatalf("first page %s", rr.Body.String())
	}
	if first.NextCursor == "1" || first.NextCursor == rr.Body.String() {
		t.Fatalf("cursor was not sealed: %q", first.NextCursor)
	}
	rr = call(s, http.MethodGet, "/api/v1/dns/messages?"+win+"&limit=1&cursor="+first.NextCursor, nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var second struct {
		Messages   []dnshist.MessageRow `json:"messages"`
		NextCursor string               `json:"next_cursor"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if len(second.Messages) != 1 || second.Messages[0].ID == first.Messages[0].ID {
		t.Fatalf("second page %s", rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/dns/messages?"+win+"&cursor=not-a-cursor", nil, auth)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad cursor %d %s", rr.Code, rr.Body.String())
	}

	rr = call(s, http.MethodGet, "/api/v1/dns/addrs?"+win+"&cidr=192.0.2.0/24", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var addrs struct {
		CIDR  string            `json:"cidr"`
		QType string            `json:"qtype"`
		Addrs []dnshist.AddrRow `json:"addrs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &addrs); err != nil {
		t.Fatal(err)
	}
	if addrs.CIDR != "192.0.2.0/24" || addrs.QType != "A" || len(addrs.Addrs) != 1 || addrs.Addrs[0].Addr != "192.0.2.10" {
		t.Fatalf("%+v %s", addrs, rr.Body.String())
	}

	rr = call(s, http.MethodGet, "/api/v1/dns/addrs?"+win+"&cidr=192.0.2.0/24&qtype=AAAA", nil, auth)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("family mismatch %d %s", rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/dns/messages?"+win, nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatal(rr.Code)
	}
	_ = db
}

func writeDNSPair(t *testing.T, db *dnshist.DB, now time.Time) {
	t.Helper()
	qpayload := dnsQueryBytes(7, "example.com")
	rpayload := dnsResponseBytes(7, "example.com", netip.MustParseAddr("192.0.2.10"))
	qmsg, err := dnshist.Parse(qpayload)
	if err != nil {
		t.Fatal(err)
	}
	rmsg, err := dnshist.Parse(rpayload)
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("127.0.0.1")
	server := netip.MustParseAddr("127.0.0.53")
	if err := db.Write(context.Background(), dnshist.Event{Time: now, Iface: "lo", IPVer: 4, Proto: "udp", Src: client, SrcPort: 54321, Dst: server, DstPort: 53, Message: &qmsg}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), dnshist.Event{Time: now.Add(time.Millisecond), Iface: "lo", IPVer: 4, Proto: "udp", Src: server, SrcPort: 53, Dst: client, DstPort: 54321, Message: &rmsg}); err != nil {
		t.Fatal(err)
	}
}

func dnsQueryBytes(id uint16, name string) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, 7)
	b = append(b, "example"...)
	b = append(b, 3)
	b = append(b, "com"...)
	b = append(b, 0, 0, 1, 0, 1)
	return b
}

func dnsResponseBytes(id uint16, name string, addr netip.Addr) []byte {
	b := dnsQueryBytes(id, name)
	b[2], b[3] = 0x81, 0x80
	b[7] = 1
	raw := addr.AsSlice()
	b = append(b, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, byte(len(raw)))
	return append(b, raw...)
}

func TestDNSNameHistoryQueryParam(t *testing.T) {
	s, _ := newAPI(t, "/api/v1", "s3cret")
	tok := pkceToken(t, s)
	auth := map[string]string{"Authorization": "Bearer " + tok}

	hist, err := dnshist.Open(config.DNS{Database: filepath.Join(t.TempDir(), "dns.db"), Retention: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer hist.Close()
	ctx := context.Background()
	if _, err := hist.BeginSession(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 14, 18, 0, 0, time.UTC)
	rootQ := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	msg, err := dnshist.Parse(rootQ)
	if err != nil {
		t.Fatal(err)
	}
	if err := hist.Write(ctx, dnshist.Event{
		Time: now, Iface: "lo", IPVer: 4, Proto: "udp",
		Src: netip.MustParseAddr("127.0.0.1"), SrcPort: 54321,
		Dst: netip.MustParseAddr("127.0.0.53"), DstPort: 53, Message: &msg,
	}); err != nil {
		t.Fatal(err)
	}
	dq, err := dnshist.NewQuery(hist)
	if err != nil {
		t.Fatal(err)
	}
	s.SetDNS(dq)

	rr := call(s, http.MethodGet, "/api/v1/dns/names?name=.&start=2026-12-27T14:00:00Z&end=2026-12-27T15:00:00Z", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("root name history query param got %d: %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Name   string `json:"name"`
		Events []any  `json:"events"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != "." || len(out.Events) != 1 {
		t.Fatalf("unexpected root history: %+v", out)
	}
}
