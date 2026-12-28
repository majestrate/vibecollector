package api

import (
	"context"
	"net/http"
	"net/netip"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/flow"
	"github.com/majestrate/vibecollector/internal/store"
)

const (
	geoipBackfillLimitDefault = 100
	geoipBackfillLimitMax     = 500
)

// GeoIPDirectory is the local city database behind lookup, backfill, and
// address rows that are not already stored with a GeoIP outcome.
// Lookup returns the outcome for ip. A nil directory means GeoIP is not configured.
type GeoIPDirectory interface {
	Lookup(ctx context.Context, ip netip.Addr) enrich.Result
}

// geoFields is the GeoIP annotation on one address.
// Geo is the outcome kind. Country, Region, City, Lat, and Lon are set when Geo is value.
type geoFields struct {
	Geo     string   `json:"geo,omitempty"`
	Country string   `json:"country,omitempty"`
	Region  string   `json:"region,omitempty"`
	City    string   `json:"city,omitempty"`
	Lat     *float64 `json:"lat,omitempty"`
	Lon     *float64 `json:"lon,omitempty"`
}

func (s *Server) geoIPRoutes() {
	p := s.prefix
	s.mux.HandleFunc("GET "+p+"/geoip", s.handleGeoIPLookup)
	s.mux.HandleFunc("POST "+p+"/geoip-backfill", s.handleGeoIPBackfill)
}

// geoMemo caches GeoIP annotations for the duration of one HTTP response so
// repeated addresses in talkers, reputation, exporters, and DNS pages hit the
// MMDB at most once.
type geoMemo struct {
	s    *Server
	seen map[string]geoFields
}

func (s *Server) newGeoMemo() *geoMemo {
	return &geoMemo{s: s, seen: make(map[string]geoFields)}
}

func (m *geoMemo) lookup(ctx context.Context, addr string) geoFields {
	if got, ok := m.seen[addr]; ok {
		return got
	}
	got := m.s.lookupGeo(ctx, addr)
	m.seen[addr] = got
	return got
}

// lookupGeo returns the GeoIP annotation for addr.
// A non-global address is skipped and is not looked up.
// A nil directory returns not_configured. The OTHER sentinel is not passed here.
func (s *Server) lookupGeo(ctx context.Context, addr string) geoFields {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return geoFields{Geo: string(flow.OutcomeError)}
	}
	if enrich.Classify(ip) != enrich.ScopeGlobal {
		return geoFields{Geo: string(flow.OutcomeSkipped)}
	}
	if s.geo == nil {
		return geoFields{Geo: string(flow.OutcomeNotConfigured)}
	}
	return geoFromResult(s.geo.Lookup(ctx, ip))
}

func geoFromResult(res enrich.Result) geoFields {
	out := geoFields{Geo: string(res.Kind)}
	if res.Kind != flow.OutcomeValue || res.Geo == nil {
		return out
	}
	out.Country = res.Geo.Country
	out.Region = res.Geo.Region
	out.City = res.Geo.City
	if res.Geo.HasLatLon {
		lat, lon := res.Geo.Lat, res.Geo.Lon
		out.Lat = &lat
		out.Lon = &lon
	}
	return out
}

// handleGeoIPLookup reads the city record for one address.
// ip is required. The read uses the local database and does no network I/O.
// A missing database is 503 not_configured. A bad query is 400 bad_request.
func (s *Server) handleGeoIPLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireAuth(w, r) {
		return
	}
	if s.geo == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_configured"})
		return
	}
	text := r.URL.Query().Get("ip")
	ip, err := netip.ParseAddr(text)
	if text == "" || err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	if enrich.Classify(ip) != enrich.ScopeGlobal {
		writeJSON(w, http.StatusOK, map[string]string{"kind": "skipped"})
		return
	}
	res := s.geo.Lookup(r.Context(), ip)
	body := map[string]any{"kind": string(res.Kind)}
	if res.Kind == flow.OutcomeError {
		code := res.ErrCode
		if code == "" {
			code = "lookup"
		}
		body["code"] = code
	}
	if res.Kind == flow.OutcomeValue && res.Geo != nil {
		if res.Geo.Country != "" {
			body["country"] = res.Geo.Country
		}
		if res.Geo.Region != "" {
			body["region"] = res.Geo.Region
		}
		if res.Geo.City != "" {
			body["city"] = res.Geo.City
		}
		if res.Geo.HasLatLon {
			body["lat"] = res.Geo.Lat
			body["lon"] = res.Geo.Lon
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// handleGeoIPBackfill writes missing GeoIP outcomes onto one page of stored flows.
// start and end, both RFC 3339, limit the write to that half-open window.
// Omitting both updates every stored flow. Supplying one of them is 400 bad_range.
// limit defaults to 100 and cannot exceed 500. cursor is the next_cursor from the previous page.
// The first page omits cursor. A cursor that is not this route's keyset is 400 bad_range.
// Value and skipped rows are not changed. A non-global address is stored as skipped.
// A database miss is stored as no_data. A lookup error leaves that address unchanged.
// next_cursor is empty when there is no next page. Pass it back as cursor to continue.
// geo_country_5m and geo_path_5m are not rebuilt. A missing database is 503 not_configured.
func (s *Server) handleGeoIPBackfill(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireAuth(w, r) {
		return
	}
	if s.geo == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_configured"})
		return
	}
	window, err := parseBackfillWindow(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	limit, err := parseDNSLimit(r.URL.Query().Get("limit"), geoipBackfillLimitDefault, geoipBackfillLimitMax)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	after, err := openCursor(s.cursorKey, cursorAADGeoIPBackfill, r.URL.Query().Get("cursor"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	if after != "" {
		if _, err := netip.ParseAddr(after); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), backfillTimeout)
	defer cancel()
	page, err := s.q.GeoIPBackfillAddrs(ctx, window, after, limit)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	fills, counts, err := s.geoFills(ctx, page.Addrs)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	stats, err := s.clients.ApplyGeoIPBackfill(ctx, window, fills)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	next, err := sealCursor(s.cursorKey, cursorAADGeoIPBackfill, page.NextCursor)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	s.cache.Clear()
	writeJSON(w, http.StatusOK, map[string]any{
		"addresses":     len(page.Addrs),
		"src_rows":      stats.SrcRows,
		"dst_rows":      stats.DstRows,
		"values":        counts.values,
		"no_data":       counts.noData,
		"skipped":       counts.skipped,
		"lookup_errors": counts.lookupErrors,
		"next_cursor":   next,
	})
}

func (s *Server) geoFills(ctx context.Context, addrs []string) ([]store.GeoIPFill, backfillCounts, error) {
	fills := make([]store.GeoIPFill, 0, len(addrs))
	var counts backfillCounts
	for _, text := range addrs {
		if ctx.Err() != nil {
			return nil, counts, store.ErrQueryTimeout
		}
		addr, err := netip.ParseAddr(text)
		if err != nil {
			counts.lookupErrors++
			continue
		}
		if enrich.Classify(addr) != enrich.ScopeGlobal {
			fills = append(fills, store.GeoIPFill{Addr: text, Outcome: "skipped"})
			counts.skipped++
			continue
		}
		res := s.geo.Lookup(ctx, addr)
		switch res.Kind {
		case flow.OutcomeValue:
			if res.Geo == nil {
				counts.lookupErrors++
				continue
			}
			fill := store.GeoIPFill{
				Addr:    text,
				Outcome: "value",
				Country: res.Geo.Country,
				Region:  res.Geo.Region,
				City:    res.Geo.City,
			}
			if res.Geo.HasLatLon {
				lat, lon := res.Geo.Lat, res.Geo.Lon
				fill.Lat, fill.Lon = &lat, &lon
			}
			fills = append(fills, fill)
			counts.values++
		case flow.OutcomeNoData:
			fills = append(fills, store.GeoIPFill{Addr: text, Outcome: "no_data"})
			counts.noData++
		default:
			if ctx.Err() != nil {
				return nil, counts, store.ErrQueryTimeout
			}
			counts.lookupErrors++
		}
	}
	return fills, counts, nil
}
