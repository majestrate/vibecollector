package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/majestrate/vibecollector/internal/decode"
	"github.com/majestrate/vibecollector/internal/dnshist"
)

func (s *Server) dnsRoutes() {
	p := s.prefix
	s.mux.HandleFunc("GET "+p+"/dns/sessions", s.handleDNSSessions)
	s.mux.HandleFunc("GET "+p+"/dns/messages", s.handleDNSMessages)
	s.mux.HandleFunc("GET "+p+"/dns/messages/{id}", s.handleDNSMessage)
	s.mux.HandleFunc("GET "+p+"/dns/names", s.handleDNSNames)
	s.mux.HandleFunc("GET "+p+"/dns/names/{name}", s.handleDNSName)
	s.mux.HandleFunc("GET "+p+"/dns/clients", s.handleDNSClients)
	s.mux.HandleFunc("GET "+p+"/dns/failures", s.handleDNSFailures)
	s.mux.HandleFunc("GET "+p+"/dns/addrs", s.handleDNSAddrs)
}

func (s *Server) dnsReady(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireAuth(w, r) {
		return false
	}
	if s.dns == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_configured"})
		return false
	}
	return true
}

func (s *Server) handleDNSSessions(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	limit, err := parseDNSLimit(r.URL.Query().Get("limit"), 50, 500)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	rows, err := s.dns.Sessions(r.Context(), limit)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": rows})
}

func (s *Server) handleDNSMessages(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	f, err := parseDNSMessageFilter(r.URL.Query(), rg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	plain, err := openCursor(s.cursorKey, cursorAADMessages, r.URL.Query().Get("cursor"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	f.Cursor = plain
	page, err := s.dns.Messages(r.Context(), f)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	next, err := sealCursor(s.cursorKey, cursorAADMessages, page.NextCursor)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["messages"] = s.dnsMessagesJSON(r.Context(), page.Messages)
	body["next_cursor"] = next
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDNSMessage(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	raw := r.URL.Query().Get("raw") == "1"
	detail, ok, err := s.dns.Message(r.Context(), id, raw)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	writeJSON(w, http.StatusOK, s.dnsMessageJSON(r.Context(), detail))
}

func (s *Server) handleDNSNames(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	if name := r.URL.Query().Get("name"); name != "" {
		s.serveDNSNameHistory(w, r, name)
		return
	}
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	q := r.URL.Query()
	limit, err := parseDNSLimit(q.Get("limit"), 100, 1000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	var qtype *uint16
	if s := q.Get("qtype"); s != "" {
		n, ok := dnshist.ParseType(s)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
			return
		}
		qtype = &n
	}
	rows, err := s.dns.Names(r.Context(), rg, qtype, q.Get("iface"), limit)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["names"] = rows
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDNSName(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	s.serveDNSNameHistory(w, r, r.PathValue("name"))
}

func (s *Server) serveDNSNameHistory(w http.ResponseWriter, r *http.Request, name string) {
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	limit, err := parseDNSLimit(r.URL.Query().Get("limit"), 100, 1000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	rows, err := s.dns.NameHistory(r.Context(), rg, name, limit)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["name"] = dnshist.CanonicalName(name)
	body["events"] = s.dnsEventsJSON(r.Context(), rows)
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDNSClients(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	limit, err := parseDNSLimit(r.URL.Query().Get("limit"), 100, 1000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	rows, err := s.dns.Clients(r.Context(), rg, r.URL.Query().Get("iface"), limit)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["clients"] = s.dnsClientsJSON(r.Context(), rows)
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDNSFailures(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	q := r.URL.Query()
	limit, err := parseDNSLimit(q.Get("limit"), 100, 1000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	plain, err := openCursor(s.cursorKey, cursorAADFailures, q.Get("cursor"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	page, err := s.dns.Failures(r.Context(), rg, q.Get("iface"), limit, plain)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	next, err := sealCursor(s.cursorKey, cursorAADFailures, page.NextCursor)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["failures"] = s.dnsFailuresJSON(r.Context(), page.Failures)
	body["next_cursor"] = next
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDNSAddrs(w http.ResponseWriter, r *http.Request) {
	if !s.dnsReady(w, r) {
		return
	}
	rg, err := parseDNSRange(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_range"})
		return
	}
	f, err := parseDNSAddrFilter(r.URL.Query(), rg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	plain, err := openCursor(s.cursorKey, cursorAADAddrs, r.URL.Query().Get("cursor"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_filter"})
		return
	}
	f.Cursor = plain
	page, err := s.dns.Addrs(r.Context(), f)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	next, err := sealCursor(s.cursorKey, cursorAADAddrs, page.NextCursor)
	if err != nil {
		writeQueryErr(w, err)
		return
	}
	body := dnsRangeBody(rg)
	body["cidr"] = f.Prefix.Masked().String()
	if f.QType != nil {
		body["qtype"] = dnshist.TypeName(*f.QType)
	} else if f.Prefix.Addr().Is4() {
		body["qtype"] = "A"
	} else {
		body["qtype"] = "AAAA"
	}
	body["section"] = f.Section
	body["addrs"] = s.dnsAddrsJSON(r.Context(), page.Addrs)
	body["next_cursor"] = next
	writeJSON(w, http.StatusOK, body)
}

func parseDNSRange(r *http.Request) (dnshist.Range, error) {
	q := r.URL.Query()
	var rg dnshist.Range
	rawTZ := q.Get("tz")
	if rawTZ == "" {
		rg.TZ = "UTC"
	} else if _, err := time.LoadLocation(rawTZ); err != nil {
		return rg, errBadRange
	} else {
		rg.TZ = rawTZ
	}
	if day := q.Get("day"); day != "" {
		start, end, adj, err := decode.CalendarDay(day, rawTZ)
		if err != nil {
			return rg, errBadRange
		}
		rg.Start, rg.End, rg.Day, rg.BoundaryAdjusted = start, end, day, adj
		return rg, nil
	}
	ss, es := q.Get("start"), q.Get("end")
	if ss == "" || es == "" {
		return rg, errBadRange
	}
	start, err1 := time.Parse(time.RFC3339, ss)
	end, err2 := time.Parse(time.RFC3339, es)
	if err1 != nil || err2 != nil || !end.After(start) {
		return rg, errBadRange
	}
	rg.Start, rg.End = start.UTC(), end.UTC()
	return rg, nil
}

func dnsRangeBody(rg dnshist.Range) map[string]any {
	return map[string]any{
		"start":             rg.Start.UTC().Format(time.RFC3339),
		"end":               rg.End.UTC().Format(time.RFC3339),
		"tz":                rg.TZ,
		"boundary_adjusted": rg.BoundaryAdjusted,
	}
}

func parseDNSMessageFilter(q url.Values, rg dnshist.Range) (dnshist.MessageFilter, error) {
	f := dnshist.MessageFilter{Range: rg, Name: q.Get("name"), Iface: q.Get("iface"), Src: q.Get("src"), Dst: q.Get("dst")}
	limit, err := parseDNSLimit(q.Get("limit"), 100, 1000)
	if err != nil {
		return f, err
	}
	f.Limit = limit
	if s := q.Get("qr"); s != "" {
		if s != "query" && s != "response" {
			return f, errBadRange
		}
		f.QR = s
	}
	if s := q.Get("proto"); s != "" {
		if s != "udp" && s != "tcp" {
			return f, errBadRange
		}
		f.Proto = s
	}
	if s := q.Get("qtype"); s != "" {
		n, ok := dnshist.ParseType(s)
		if !ok {
			return f, errBadRange
		}
		f.QType = &n
	}
	if s := q.Get("rcode"); s != "" {
		n, ok := dnshist.ParseRCode(s)
		if !ok {
			return f, errBadRange
		}
		f.RCode = &n
	}
	if s := q.Get("dns_id"); s != "" {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return f, err
		}
		v := uint16(n)
		f.DNSID = &v
	}
	if s := q.Get("paired"); s != "" {
		switch s {
		case "true":
			v := true
			f.Paired = &v
		case "false":
			v := false
			f.Paired = &v
		default:
			return f, errBadRange
		}
	}
	return f, nil
}

func parseDNSAddrFilter(q url.Values, rg dnshist.Range) (dnshist.AddrFilter, error) {
	f := dnshist.AddrFilter{Range: rg, Section: "answer", Name: q.Get("name"), Iface: q.Get("iface")}
	limit, err := parseDNSLimit(q.Get("limit"), 100, 1000)
	if err != nil {
		return f, err
	}
	f.Limit = limit
	cidr := strings.TrimSpace(q.Get("cidr"))
	if cidr == "" {
		return f, errBadRange
	}
	prefix, err := parseCIDR(cidr)
	if err != nil {
		return f, err
	}
	f.Prefix = prefix
	if s := q.Get("qtype"); s != "" {
		n, ok := dnshist.ParseType(s)
		if !ok || (n != 1 && n != 28) {
			return f, errBadRange
		}
		if n == 1 && !prefix.Addr().Is4() || n == 28 && prefix.Addr().Is4() {
			return f, errBadRange
		}
		f.QType = &n
	} else if prefix.Addr().Is4() {
		n := uint16(1)
		f.QType = &n
	} else {
		n := uint16(28)
		f.QType = &n
	}
	if s := q.Get("section"); s != "" {
		switch s {
		case "answer", "authority", "additional", "any":
			f.Section = s
		default:
			return f, errBadRange
		}
	}
	return f, nil
}

func (s *Server) dnsClientsJSON(ctx context.Context, rows []dnshist.ClientCount) []map[string]any {
	memo := s.newGeoMemo()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"addr":      row.Addr,
			"queries":   row.Queries,
			"last_seen": row.LastSeen,
		}
		addGeo(item, memo.lookup(ctx, row.Addr))
		out = append(out, item)
	}
	return out
}

func (s *Server) dnsAddrsJSON(ctx context.Context, rows []dnshist.AddrRow) []map[string]any {
	memo := s.newGeoMemo()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"id":         row.ID,
			"ts":         row.TS,
			"iface":      row.Iface,
			"message_id": row.MessageID,
			"qname":      row.QName,
			"name":       row.Name,
			"rtype":      row.RType,
			"ttl":        row.TTL,
			"addr":       row.Addr,
		}
		if row.QueryMessageID != nil {
			item["query_message_id"] = *row.QueryMessageID
		}
		if row.RCode != nil {
			item["rcode"] = *row.RCode
		}
		addGeo(item, memo.lookup(ctx, row.Addr))
		out = append(out, item)
	}
	return out
}

func (s *Server) dnsMessagesJSON(ctx context.Context, rows []dnshist.MessageRow) []map[string]any {
	memo := s.newGeoMemo()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"id":               row.ID,
			"ts":               row.TS,
			"iface":            row.Iface,
			"proto":            row.Proto,
			"src":              row.Src,
			"sport":            row.Sport,
			"dst":              row.Dst,
			"dport":            row.Dport,
			"dns_id":           row.DNSID,
			"qr":               row.QR,
			"qname":            row.QName,
			"qtype":            row.QType,
			"rcode":            row.RCode,
			"query_message_id": row.QueryMessageID,
		}
		addPrefixedGeo(item, "src", memo.lookup(ctx, row.Src))
		addPrefixedGeo(item, "dst", memo.lookup(ctx, row.Dst))
		out = append(out, item)
	}
	return out
}

func (s *Server) dnsMessageJSON(ctx context.Context, detail dnshist.MessageDetail) map[string]any {
	raw, err := json.Marshal(detail)
	if err != nil {
		return map[string]any{}
	}
	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil {
		return map[string]any{}
	}
	memo := s.newGeoMemo()
	addPrefixedGeo(item, "src", memo.lookup(ctx, detail.Src))
	addPrefixedGeo(item, "dst", memo.lookup(ctx, detail.Dst))
	item["answers"] = s.dnsRecordsJSON(ctx, memo, detail.Answers)
	item["authority"] = s.dnsRecordsJSON(ctx, memo, detail.Authority)
	item["additional"] = s.dnsRecordsJSON(ctx, memo, detail.Additional)
	return item
}

func (s *Server) dnsRecordsJSON(ctx context.Context, memo *geoMemo, rows []dnshist.RecordJSON) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"name":  row.Name,
			"rtype": row.RType,
			"ttl":   row.TTL,
			"rdata": row.RData,
		}
		if row.RType == "A" || row.RType == "AAAA" {
			addGeo(item, memo.lookup(ctx, row.RData))
		}
		out = append(out, item)
	}
	return out
}

func (s *Server) dnsEventsJSON(ctx context.Context, rows []dnshist.NameEvent) []map[string]any {
	memo := s.newGeoMemo()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"ts":         row.TS,
			"iface":      row.Iface,
			"qr":         row.QR,
			"src":        row.Src,
			"message_id": row.MessageID,
		}
		if row.QType != "" {
			item["qtype"] = row.QType
		}
		if row.RCode != nil {
			item["rcode"] = *row.RCode
		}
		if len(row.Answers) > 0 {
			item["answers"] = row.Answers
		}
		if row.QueryMessageID != nil {
			item["query_message_id"] = *row.QueryMessageID
		}
		addPrefixedGeo(item, "src", memo.lookup(ctx, row.Src))
		out = append(out, item)
	}
	return out
}

func (s *Server) dnsFailuresJSON(ctx context.Context, rows []dnshist.FailureRow) []map[string]any {
	memo := s.newGeoMemo()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"id":     row.ID,
			"ts":     row.TS,
			"iface":  row.Iface,
			"reason": row.Reason,
			"src":    row.Src,
			"dst":    row.Dst,
		}
		addPrefixedGeo(item, "src", memo.lookup(ctx, row.Src))
		addPrefixedGeo(item, "dst", memo.lookup(ctx, row.Dst))
		out = append(out, item)
	}
	return out
}

func addGeo(item map[string]any, geo geoFields) {
	item["geo"] = geo.Geo
	if geo.Country != "" {
		item["country"] = geo.Country
	}
	if geo.Region != "" {
		item["region"] = geo.Region
	}
	if geo.City != "" {
		item["city"] = geo.City
	}
	if geo.Lat != nil && geo.Lon != nil {
		item["lat"] = *geo.Lat
		item["lon"] = *geo.Lon
	}
}

func addPrefixedGeo(item map[string]any, prefix string, geo geoFields) {
	item[prefix+"_geo"] = geo.Geo
	if geo.Country != "" {
		item[prefix+"_country"] = geo.Country
	}
	if geo.Region != "" {
		item[prefix+"_region"] = geo.Region
	}
	if geo.City != "" {
		item[prefix+"_city"] = geo.City
	}
	if geo.Lat != nil && geo.Lon != nil {
		item[prefix+"_lat"] = *geo.Lat
		item[prefix+"_lon"] = *geo.Lon
	}
}

func parseCIDR(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits), nil
}

func parseDNSLimit(text string, def, max int) (int, error) {
	if text == "" {
		return def, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > max {
		return 0, errBadRange
	}
	return n, nil
}
