package api

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/majestrate/vibecollector/internal/enrich"
	"github.com/majestrate/vibecollector/internal/flow"
	"github.com/majestrate/vibecollector/internal/store"
)

// backfillTimeout is how long one POST /asn-backfill may read and write.
// It is longer than a hot query because it walks the addresses in the window.
const backfillTimeout = 2 * time.Minute

// ASNDirectory is the local ASN database behind the lookup and backfill routes.
// Record returns the outcome for ip and, when that outcome is value, the stored prefix.
// Prefixes lists the networks stored for asn. ok is false when asn is absent.
// name is the organization stored with those networks.
// A nil directory means the database is not configured. Those routes then change nothing.
type ASNDirectory interface {
	Record(ctx context.Context, ip netip.Addr) (enrich.Result, netip.Prefix)
	Prefixes(asn uint32) (name string, prefixes []netip.Prefix, ok bool)
}

func (s *Server) asnRoutes() {
	p := s.prefix
	s.mux.HandleFunc("GET "+p+"/asn", s.handleASNLookup)
	s.mux.HandleFunc("POST "+p+"/asn-backfill", s.handleASNBackfill)
}

// handleASNLookup reads one address or lists the prefixes for one ASN.
// Supply ip or number, not both. The read uses the local database and does no network I/O.
// A missing database is 503 not_configured. A bad query is 400 bad_request.
func (s *Server) handleASNLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireAuth(w, r) {
		return
	}
	if s.asn == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_configured"})
		return
	}
	q := r.URL.Query()
	ipText, numText := q.Get("ip"), q.Get("number")
	if (ipText == "") == (numText == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	if ipText != "" {
		s.writeASNIP(w, r, ipText)
		return
	}
	s.writeASNNumber(w, numText)
}

func (s *Server) writeASNIP(w http.ResponseWriter, r *http.Request, text string) {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	res, prefix := s.asn.Record(r.Context(), ip)
	switch res.Kind {
	case flow.OutcomeValue:
		if res.ASN == nil {
			writeJSON(w, http.StatusOK, map[string]string{"kind": "error", "code": "lookup"})
			return
		}
		body := map[string]any{"kind": "value", "asn": res.ASN.Number, "name": res.ASN.Name}
		if prefix.IsValid() {
			body["prefix"] = prefix.String()
		}
		writeJSON(w, http.StatusOK, body)
	case flow.OutcomeNoData:
		writeJSON(w, http.StatusOK, map[string]string{"kind": "no_data"})
	case flow.OutcomeError:
		code := res.ErrCode
		if code == "" {
			code = "lookup"
		}
		writeJSON(w, http.StatusOK, map[string]string{"kind": "error", "code": code})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"kind": string(res.Kind)})
	}
}

func (s *Server) writeASNNumber(w http.ResponseWriter, text string) {
	asn, ok := parseASNNumber(text)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	name, prefixes, found := s.asn.Prefixes(asn)
	if !found {
		writeJSON(w, http.StatusOK, map[string]any{"kind": "no_data", "asn": asn, "prefixes": []string{}})
		return
	}
	textPrefixes := make([]string, len(prefixes))
	for i, p := range prefixes {
		textPrefixes[i] = p.String()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":     "value",
		"asn":      asn,
		"name":     name,
		"prefixes": textPrefixes,
	})
}

// handleASNBackfill writes missing ASN outcomes onto stored flows.
// start and end, both RFC 3339, limit the write to that half-open window.
// Omitting both updates every stored flow. Supplying one of them is 400 bad_range.
// Value and skipped rows are not changed. A non-global address is stored as skipped.
// A database miss is stored as no_data. A lookup error leaves that address unchanged.
// asn_1m is not rebuilt. A missing database is 503 not_configured and writes nothing.
func (s *Server) handleASNBackfill(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireAuth(w, r) {
		return
	}
	if s.asn == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_configured"})
		return
	}
	window, err := parseBackfillWindow(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), backfillTimeout)
	defer cancel()
	addrs, err := s.q.ASNBackfillAddrs(ctx, window)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	fills, counts, err := s.asnFills(ctx, addrs)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	stats, err := s.clients.ApplyASNBackfill(ctx, window, fills)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	s.cache.Clear()
	writeJSON(w, http.StatusOK, map[string]any{
		"addresses":     len(addrs),
		"src_rows":      stats.SrcRows,
		"dst_rows":      stats.DstRows,
		"values":        counts.values,
		"no_data":       counts.noData,
		"skipped":       counts.skipped,
		"lookup_errors": counts.lookupErrors,
	})
}

type backfillCounts struct {
	values       int
	noData       int
	skipped      int
	lookupErrors int
}

func (s *Server) asnFills(ctx context.Context, addrs []string) ([]store.ASNFill, backfillCounts, error) {
	fills := make([]store.ASNFill, 0, len(addrs))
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
			fills = append(fills, store.ASNFill{Addr: text, Outcome: "skipped"})
			counts.skipped++
			continue
		}
		res, _ := s.asn.Record(ctx, addr)
		switch res.Kind {
		case flow.OutcomeValue:
			if res.ASN == nil {
				counts.lookupErrors++
				continue
			}
			fills = append(fills, store.ASNFill{
				Addr:    text,
				Outcome: "value",
				Number:  res.ASN.Number,
				Name:    res.ASN.Name,
			})
			counts.values++
		case flow.OutcomeNoData:
			fills = append(fills, store.ASNFill{Addr: text, Outcome: "no_data"})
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

func parseBackfillWindow(r *http.Request) (store.ASNBackfillWindow, error) {
	q := r.URL.Query()
	ss, es := q.Get("start"), q.Get("end")
	if ss == "" && es == "" {
		return store.ASNBackfillWindow{Unbounded: true}, nil
	}
	if ss == "" || es == "" {
		return store.ASNBackfillWindow{}, errBadRange
	}
	start, err1 := time.Parse(time.RFC3339, ss)
	end, err2 := time.Parse(time.RFC3339, es)
	if err1 != nil || err2 != nil || !end.After(start) {
		return store.ASNBackfillWindow{}, errBadRange
	}
	return store.ASNBackfillWindow{Start: start.UTC(), End: end.UTC()}, nil
}

// parseASNNumber reads a decimal ASN with no sign and no leading zero.
// The result is false when text is empty, zero, or does not fit in uint32.
func parseASNNumber(text string) (uint32, bool) {
	if text == "" || text[0] < '1' || text[0] > '9' {
		return 0, false
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint32(n), true
}
