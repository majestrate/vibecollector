package api

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/flow"
)

type fakeGeoIP struct{}

func (fakeGeoIP) Lookup(_ context.Context, ip netip.Addr) enrich.Result {
	if ip.String() == "8.8.8.8" {
		return enrich.Result{
			Provider: enrich.ProviderGeoIP,
			Kind:     flow.OutcomeValue,
			Geo: &enrich.Geo{
				Country:   "US",
				Region:    "California",
				City:      "Mountain View",
				Lat:       37.4056,
				Lon:       -122.0775,
				HasLatLon: true,
			},
		}
	}
	return enrich.Result{Provider: enrich.ProviderGeoIP, Kind: flow.OutcomeNoData}
}

func TestGeoIPLookupNotConfigured(t *testing.T) {
	s, _ := newAPI(t, "/api/v1", "s3cret")
	tok := clientToken(t, s, "s3cret")
	auth := map[string]string{"Authorization": "Bearer " + tok}
	if rr := call(s, http.MethodGet, "/api/v1/geoip?ip=8.8.8.8", nil, nil); rr.Code != http.StatusUnauthorized {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr := call(s, http.MethodGet, "/api/v1/geoip?ip=8.8.8.8", nil, auth)
	if rr.Code != http.StatusServiceUnavailable || mustJSON(t, rr.Body.Bytes())["error"] != "not_configured" {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodPost, "/api/v1/geoip-backfill", nil, auth)
	if rr.Code != http.StatusServiceUnavailable || mustJSON(t, rr.Body.Bytes())["error"] != "not_configured" {
		t.Fatal(rr.Code, rr.Body.String())
	}
}

func TestGeoIPLookupFiltersAndBackfill(t *testing.T) {
	s, db := newAPI(t, "/api/v1", "s3cret")
	s.geo = fakeGeoIP{}
	tok := clientToken(t, s, "s3cret")
	auth := map[string]string{"Authorization": "Bearer " + tok}

	rr := call(s, http.MethodGet, "/api/v1/geoip?ip=8.8.8.8", nil, auth)
	body := mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK || body["kind"] != "value" || body["country"] != "US" || body["city"] != "Mountain View" {
		t.Fatal(rr.Code, body)
	}
	rr = call(s, http.MethodGet, "/api/v1/geoip?ip=192.168.0.1", nil, auth)
	if mustJSON(t, rr.Body.Bytes())["kind"] != "skipped" {
		t.Fatal(rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/geoip?ip=1.1.1.1", nil, auth)
	if mustJSON(t, rr.Body.Bytes())["kind"] != "no_data" {
		t.Fatal(rr.Body.String())
	}
	for _, target := range []string{"/api/v1/geoip", "/api/v1/geoip?ip=nope"} {
		rr = call(s, http.MethodGet, target, nil, auth)
		if rr.Code != http.StatusBadRequest {
			t.Fatal(target, rr.Code, rr.Body.String())
		}
	}

	start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	end := start.Add(2 * time.Minute)
	missingGeo := geoFlow(start.Add(2*time.Second), "9.9.9.9", "4.4.4.4", "", "", 0, 0, 0, 0)
	missingGeo.SrcEnrich.Geo.Kind = flow.OutcomeNotConfigured
	writeFlows(t, db, s.q, []flow.Flow{
		geoFlow(start.Add(time.Second), "8.8.8.8", "1.1.1.1", "Mountain View", "Berlin", 37.4, 52.5, -122.1, 13.4),
		missingGeo,
	}, start, end)

	win := "start=" + url.QueryEscape(start.Format(time.RFC3339)) + "&end=" + url.QueryEscape(end.Format(time.RFC3339))
	rr = call(s, http.MethodGet, "/api/v1/flows?"+win+"&city=Mountain%20View", nil, auth)
	page := mustJSON(t, rr.Body.Bytes())
	flows, _ := page["flows"].([]any)
	if rr.Code != http.StatusOK || len(flows) != 1 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	row := flows[0].(map[string]any)
	if row["src"] != "8.8.8.8" || row["src_city"] != "Mountain View" || row["src_country"] != "US" {
		t.Fatal(row)
	}

	rr = call(s, http.MethodGet, "/api/v1/flows?"+win+"&min_lat=50&max_lat=53&min_lon=13&max_lon=14", nil, auth)
	page = mustJSON(t, rr.Body.Bytes())
	flows, _ = page["flows"].([]any)
	if rr.Code != http.StatusOK || len(flows) != 1 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/flows?"+win+"&min_lat=10&max_lat=1", nil, auth)
	if rr.Code != http.StatusBadRequest {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/timeseries?"+win+"&city=Mountain%20View", nil, auth)
	if rr.Code != http.StatusOK || mustJSON(t, rr.Body.Bytes())["source"] != "flows" {
		t.Fatal(rr.Code, rr.Body.String())
	}

	rr = call(s, http.MethodGet, "/api/v1/talkers?"+win+"&by=src&city=Mountain%20View", nil, auth)
	talkers := mustJSON(t, rr.Body.Bytes())
	rows, _ := talkers["rows"].([]any)
	if rr.Code != http.StatusOK || len(rows) == 0 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var sawTalker bool
	for _, item := range rows {
		got := item.(map[string]any)
		if got["addr"] == "8.8.8.8" {
			if got["geo"] != "value" || got["city"] != "Mountain View" {
				t.Fatal(got)
			}
			sawTalker = true
		}
	}
	if !sawTalker {
		t.Fatal(rows)
	}

	rr = call(s, http.MethodPost, "/api/v1/geoip-backfill?"+win+"&limit=1", nil, auth)
	filled := mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code, rr.Body.String())
	}
	if filled["addresses"].(float64) != 1 || filled["next_cursor"] == "" {
		t.Fatal(filled)
	}
	if filled["next_cursor"] == "4.4.4.4" || filled["next_cursor"] == "9.9.9.9" {
		t.Fatalf("cursor was not sealed: %v", filled["next_cursor"])
	}
	updated := filled["src_rows"].(float64) + filled["dst_rows"].(float64)
	firstCursor, _ := filled["next_cursor"].(string)
	rr = call(s, http.MethodPost, "/api/v1/geoip-backfill?"+win+"&limit=1&cursor="+url.QueryEscape(firstCursor), nil, auth)
	filled = mustJSON(t, rr.Body.Bytes())
	if rr.Code != http.StatusOK || filled["addresses"].(float64) != 1 || filled["next_cursor"] != "" {
		t.Fatal(rr.Code, rr.Body.String())
	}
	updated += filled["src_rows"].(float64) + filled["dst_rows"].(float64)
	if updated < 1 {
		t.Fatal(filled)
	}
	rr = call(s, http.MethodPost, "/api/v1/geoip-backfill?"+win+"&cursor=not-a-cursor", nil, auth)
	if rr.Code != http.StatusBadRequest || mustJSON(t, rr.Body.Bytes())["error"] != "bad_range" {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodPost, "/api/v1/geoip-backfill?"+win+"&limit=501", nil, auth)
	if rr.Code != http.StatusBadRequest {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = call(s, http.MethodGet, "/api/v1/flows?"+win+"&src=9.9.9.9", nil, auth)
	page = mustJSON(t, rr.Body.Bytes())
	flows, _ = page["flows"].([]any)
	if len(flows) != 1 {
		t.Fatal(rr.Body.String())
	}
	row = flows[0].(map[string]any)
	if row["src_geo"] != "no_data" {
		t.Fatal(row)
	}

	doc := mustJSON(t, call(s, http.MethodGet, "/openapi.json", nil, nil).Body.Bytes())
	paths := doc["paths"].(map[string]any)
	assertOAuth(t, paths, "/api/v1/geoip")
	backfill, ok := paths["/api/v1/geoip-backfill"].(map[string]any)
	if !ok {
		t.Fatal("missing backfill")
	}
	if _, ok := backfill["post"]; !ok {
		t.Fatal(backfill)
	}
}

func geoFlow(start time.Time, src, dst, srcCity, dstCity string, srcLat, dstLat, srcLon, dstLon float64) flow.Flow {
	f := flowAt(start, src, dst, 443, 1, 1, false, nil, "", "", "")
	if srcCity != "" {
		f.SrcEnrich.Geo = flow.Outcome{Kind: flow.OutcomeValue, Country: "US", Region: "California", City: srcCity, Lat: srcLat, Lon: srcLon, HasLatLon: true}
	}
	if dstCity != "" {
		f.DstEnrich.Geo = flow.Outcome{Kind: flow.OutcomeValue, Country: "DE", Region: "BE", City: dstCity, Lat: dstLat, Lon: dstLon, HasLatLon: true}
	}
	return f
}

type countingGeoIP struct {
	calls int
}

func (c *countingGeoIP) Lookup(_ context.Context, ip netip.Addr) enrich.Result {
	c.calls++
	return enrich.Result{
		Provider: enrich.ProviderGeoIP,
		Kind:     flow.OutcomeValue,
		Geo:      &enrich.Geo{Country: "US"},
	}
}

func TestGeoMemoDeduplicatesPerResponse(t *testing.T) {
	cg := &countingGeoIP{}
	s := &Server{geo: cg}
	memo := s.newGeoMemo()
	for i := 0; i < 10; i++ {
		got := memo.lookup(context.Background(), "8.8.8.8")
		if got.Country != "US" {
			t.Fatalf("unexpected geo: %+v", got)
		}
	}
	if cg.calls != 1 {
		t.Fatalf("expected 1 MMDB lookup for 10 repeated IPs, got %d", cg.calls)
	}
}
