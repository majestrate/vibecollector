package api

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/majestrate/vibecollector/internal/enrich/iptoasn"
	"github.com/majestrate/vibecollector/internal/flow"
)

func TestASNLookupNotConfigured(t *testing.T) {
	s, _ := newAPI(t, "/api/v1", "s3cret")
	tok := clientToken(t, s, "s3cret")
	auth := map[string]string{"Authorization": "Bearer " + tok}
	if rr := call(s, http.MethodGet, "/api/v1/asn?ip=8.8.8.8", nil, nil); rr.Code != http.StatusUnauthorized {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr := call(s, http.MethodGet, "/api/v1/asn?ip=8.8.8.8", nil, auth)
	if rr.Code != http.StatusServiceUnavailable || mustJSON(t, rr.Body.Bytes())["error"] != "not_configured" {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodPost, "/api/v1/asn-backfill", nil, auth)
	if rr.Code != http.StatusServiceUnavailable || mustJSON(t, rr.Body.Bytes())["error"] != "not_configured" {
		t.Fatal(rr.Code, rr.Body.String())
	}
}

func TestASNLookupAndBackfill(t *testing.T) {
	s, db := newAPI(t, "/api/v1", "s3cret")
	asn := openTestASN(t)
	s.asn = asn
	tok := clientToken(t, s, "s3cret")
	auth := map[string]string{"Authorization": "Bearer " + tok}

	rr := call(s, http.MethodGet, "/api/v1/asn?ip=8.8.8.8", nil, auth)
	body := mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK || body["kind"] != "value" || body["asn"] != float64(15169) || body["name"] != "GOOGLE" || body["prefix"] != "8.8.8.0/24" {
		t.Fatal(rr.Code, body)
	}
	rr = call(s, http.MethodGet, "/api/v1/asn?ip="+url.QueryEscape("::ffff:1.1.1.1"), nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	if body["asn"] != float64(13335) || body["prefix"] != "1.1.1.0/24" {
		t.Fatal(body)
	}
	rr = call(s, http.MethodGet, "/api/v1/asn?ip=4.4.4.4", nil, auth)
	if mustJSON(t, rr.Body.Bytes())["kind"] != "no_data" {
		t.Fatal(rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/asn?ip=9.9.9.9", nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	if body["kind"] != "error" || body["code"] != "asn_range" {
		t.Fatal(body)
	}
	rr = call(s, http.MethodGet, "/api/v1/asn?number=15169", nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	prefs, _ := body["prefixes"].([]any)
	if body["kind"] != "value" || body["name"] != "GOOGLE" || len(prefs) != 2 {
		t.Fatal(body)
	}
	saw := map[string]bool{}
	for _, p := range prefs {
		saw[p.(string)] = true
	}
	if !saw["8.8.8.0/24"] || !saw["2001:4860:4860::/48"] {
		t.Fatal(prefs)
	}
	rr = call(s, http.MethodGet, "/api/v1/asn?number=1", nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	if body["kind"] != "no_data" || len(body["prefixes"].([]any)) != 0 {
		t.Fatal(body)
	}
	for _, target := range []string{"/api/v1/asn", "/api/v1/asn?ip=nope", "/api/v1/asn?number=0", "/api/v1/asn?ip=8.8.8.8&number=15169"} {
		rr = call(s, http.MethodGet, target, nil, auth)
		if rr.Code != http.StatusBadRequest || mustJSON(t, rr.Body.Bytes())["error"] != "bad_request" {
			t.Fatal(target, rr.Code, rr.Body.String())
		}
	}

	start := time.Now().UTC().Truncate(time.Minute).Add(-30 * time.Minute)
	end := start.Add(time.Hour)
	outside := start.Add(-2 * time.Hour)
	missing := flow.Endpoint{
		Scope: "global",
		Geo:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
		ASN:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
		Rep:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
	}
	kept := flow.Endpoint{
		Scope: "global",
		Geo:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
		ASN:   flow.Outcome{Kind: flow.OutcomeValue, ASN: 999, ASNName: "KEEP"},
		Rep:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
	}
	keptDst := flow.Endpoint{
		Scope: "global",
		Geo:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
		ASN:   flow.Outcome{Kind: flow.OutcomeValue, ASN: 13335, ASNName: "CLOUDFLARENET"},
		Rep:   flow.Outcome{Kind: flow.OutcomeNotConfigured},
	}
	flows := []flow.Flow{
		asnFlow(start.Add(time.Minute), "8.8.8.8", "1.1.1.1", missing, missing),
		asnFlow(start.Add(2*time.Minute), "192.168.1.10", "4.4.4.4", missing, missing),
		asnFlow(start.Add(3*time.Minute), "9.9.9.9", "8.8.8.8", missing, missing),
		asnFlow(start.Add(4*time.Minute), "8.8.8.8", "1.1.1.1", kept, keptDst),
		asnFlow(outside, "8.8.8.8", "1.1.1.1", missing, missing),
	}
	writeFlows(t, db, s.q, flows, outside, end)
	win := "start=" + url.QueryEscape(start.Format(time.RFC3339)) + "&end=" + url.QueryEscape(end.Format(time.RFC3339))
	rr = call(s, http.MethodPost, "/api/v1/asn-backfill?"+win, nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatal(rr.Code)
	}
	rr = call(s, http.MethodPost, "/api/v1/asn-backfill?start="+url.QueryEscape(start.Format(time.RFC3339)), nil, auth)
	if rr.Code != http.StatusBadRequest || mustJSON(t, rr.Body.Bytes())["error"] != "bad_range" {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodPost, "/api/v1/asn-backfill?"+win, nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, body)
	}
	if body["addresses"] != float64(5) || body["values"] != float64(2) || body["no_data"] != float64(1) || body["skipped"] != float64(1) || body["lookup_errors"] != float64(1) {
		t.Fatal(body)
	}
	if body["src_rows"] != float64(2) || body["dst_rows"] != float64(3) {
		t.Fatal(body)
	}
	page := mustJSON(t, call(s, http.MethodGet, "/api/v1/flows?"+win+"&limit=100", nil, auth).Body.Bytes())
	rows, _ := page["flows"].([]any)
	var sawGap, sawKeep, sawPrivate, sawRange bool
	for _, item := range rows {
		row := item.(map[string]any)
		switch {
		case row["src"] == "8.8.8.8" && row["dst"] == "1.1.1.1" && row["src_asn"] == "value" && row["src_asn_number"] == float64(15169):
			if row["src_asn_name"] != "GOOGLE" || row["dst_asn_number"] != float64(13335) || row["dst_asn_name"] != "CLOUDFLARENET" {
				t.Fatal(row)
			}
			sawGap = true
		case row["src"] == "8.8.8.8" && row["src_asn_number"] == float64(999):
			if row["src_asn_name"] != "KEEP" || row["dst_asn_number"] != float64(13335) {
				t.Fatal(row)
			}
			sawKeep = true
		case row["src"] == "192.168.1.10":
			if row["src_asn"] != "skipped" || row["dst_asn"] != "no_data" || row["src_asn_number"] != nil || row["dst_asn_number"] != nil {
				t.Fatal(row)
			}
			sawPrivate = true
		case row["src"] == "9.9.9.9":
			if row["src_asn"] != "not_configured" || row["dst_asn"] != "value" || row["dst_asn_number"] != float64(15169) {
				t.Fatal(row)
			}
			sawRange = true
		}
	}
	if !sawGap || !sawKeep || !sawPrivate || !sawRange {
		t.Fatalf("gap %v keep %v private %v range %v rows %d", sawGap, sawKeep, sawPrivate, sawRange, len(rows))
	}

	rr = call(s, http.MethodPost, "/api/v1/asn-backfill", nil, auth)
	body = mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK || body["src_rows"] != float64(1) || body["dst_rows"] != float64(1) {
		t.Fatal(rr.Code, body)
	}

	doc := mustJSON(t, call(s, http.MethodGet, "/openapi.json", nil, nil).Body.Bytes())
	paths := doc["paths"].(map[string]any)
	assertOAuth(t, paths, "/api/v1/asn")
	backfill, ok := paths["/api/v1/asn-backfill"].(map[string]any)
	if !ok {
		t.Fatal("missing backfill")
	}
	if _, ok := backfill["post"]; !ok {
		t.Fatal(backfill)
	}
}

func asnFlow(start time.Time, src, dst string, srcEP, dstEP flow.Endpoint) flow.Flow {
	f := flowAt(start, src, dst, 443, 1, 1, false, nil, "", "", "")
	f.SrcEnrich = srcEP
	f.DstEnrich = dstEP
	return f
}

func openTestASN(t *testing.T) *iptoasn.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), iptoasn.FileName)
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-ASN",
		Description:             map[string]string{"en": "test"},
		IPVersion:               6,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]mmdbtype.DataType{
		"8.8.8.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
		"1.1.1.0/24": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(13335),
			"autonomous_system_organization": mmdbtype.String("CLOUDFLARENET"),
		},
		"2001:4860:4860::/48": mmdbtype.Map{
			"autonomous_system_number":       mmdbtype.Uint32(15169),
			"autonomous_system_organization": mmdbtype.String("GOOGLE"),
		},
		"9.9.9.0/24": mmdbtype.Map{
			"autonomous_system_number": mmdbtype.Uint64(1 << 32),
		},
	}
	for cidr, rec := range records {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(network, rec); err != nil {
			t.Fatal(cidr, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteTo(f); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := iptoasn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
