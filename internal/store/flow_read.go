package store

import (
	"database/sql"
	"fmt"
)

// flowReadSuffixes are the prepared variants of each flow-table read.
// The empty suffix is the sentinel form used when no equality filter is set.
var flowReadSuffixes = []string{
	"", "_src", "_dst", "_exporter", "_proto", "_noproto",
	"_src_port", "_dst_port", "_port", "_country", "_city", "_asn",
}

// flowReadSet is one flow-table query and the equality variants that can use
// a matching index. Callers pick a variant from the filter and bind that
// variant's arguments. SQL text stays in the embedded files.
type flowReadSet map[string]*sql.Stmt

func prepareFlowReads(pool *sql.DB, base string) (flowReadSet, map[*sql.Stmt]string, error) {
	set := make(flowReadSet, len(flowReadSuffixes))
	texts := make(map[*sql.Stmt]string, len(flowReadSuffixes))
	for _, suffix := range flowReadSuffixes {
		name := base + suffix + ".sql"
		text, err := loadSQL(name)
		if err != nil {
			closeFlowReads(set)
			return nil, nil, err
		}
		stmt, err := pool.Prepare(text)
		if err != nil {
			closeFlowReads(set)
			return nil, nil, fmt.Errorf("store: prepare %s: %w", name, err)
		}
		set[suffix] = stmt
		texts[stmt] = text
	}
	return set, texts, nil
}

func closeFlowReads(set flowReadSet) {
	for _, stmt := range set {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
}

// flowReadSuffix chooses the prepared statement whose equality can use an index.
// A more selective address or exporter wins over port, ASN, country, city, and protocol.
func flowReadSuffix(f Filter) string {
	switch {
	case f.Src != nil:
		return "_src"
	case f.Dst != nil:
		return "_dst"
	case f.Exporter != nil:
		return "_exporter"
	case f.SrcPort != nil:
		return "_src_port"
	case f.DstPort != nil:
		return "_dst_port"
	case f.Port != nil:
		return "_port"
	case f.ASN != nil:
		return "_asn"
	case f.Country != nil:
		return "_country"
	case f.City != nil:
		return "_city"
	case f.noProtocol:
		return "_noproto"
	case f.Proto != nil:
		return "_proto"
	default:
		return ""
	}
}

func (s flowReadSet) stmt(f Filter) *sql.Stmt {
	if s == nil {
		return nil
	}
	if stmt := s[flowReadSuffix(f)]; stmt != nil {
		return stmt
	}
	return s[""]
}

// flowSideArgs binds one copy of the flow filters for suffix.
// start and end are the query window, used by the port, country, and ASN
// variants whose index lookup repeats that window.
func flowSideArgs(f Filter, suffix string, repSubstr bool, start, end int64) []any {
	src, dst := "", ""
	if f.Src != nil {
		src = f.Src.String()
	}
	if f.Dst != nil {
		dst = f.Dst.String()
	}
	port, srcPort, dstPort := -1, -1, -1
	if f.Port != nil {
		port = int(*f.Port)
	}
	if f.SrcPort != nil {
		srcPort = int(*f.SrcPort)
	}
	if f.DstPort != nil {
		dstPort = int(*f.DstPort)
	}
	protoMode, proto := 0, 0
	if f.noProtocol {
		protoMode = 1
	} else if f.Proto != nil {
		protoMode = 2
		proto = int(*f.Proto)
	}
	exporter := ""
	if f.Exporter != nil {
		exporter = f.Exporter.String()
	}
	country := ""
	if f.Country != nil {
		country = *f.Country
	}
	asn := int64(-1)
	if f.ASN != nil {
		asn = int64(*f.ASN)
	}
	reputation := ""
	repMode := 0
	if f.Reputation != nil {
		reputation = *f.Reputation
		if repSubstr {
			repMode = 1
		}
	}
	sampled := -1
	if f.Sampled != nil {
		sampled = boolInt(*f.Sampled)
	}

	args := make([]any, 0, 48)
	if suffix == "_src" {
		args = append(args, src)
	} else {
		args = append(args, src, src)
	}
	if suffix == "_dst" {
		args = append(args, dst)
	} else {
		args = append(args, dst, dst)
	}
	if suffix == "_port" {
		args = append(args, port, start, end, port, start, end)
	} else {
		args = append(args, port, port, port)
	}
	if suffix == "_src_port" {
		args = append(args, srcPort)
	} else {
		args = append(args, srcPort, srcPort)
	}
	if suffix == "_dst_port" {
		args = append(args, dstPort)
	} else {
		args = append(args, dstPort, dstPort)
	}
	switch suffix {
	case "_noproto":
	case "_proto":
		args = append(args, proto)
	default:
		args = append(args, protoMode, protoMode, protoMode, proto)
	}
	if suffix == "_exporter" {
		args = append(args, exporter)
	} else {
		args = append(args, exporter, exporter)
	}
	if suffix == "_country" {
		args = append(args, country, start, end, country, start, end)
	} else if suffix != "_city" {
		args = append(args, country, country, country)
	}
	city := ""
	if f.City != nil {
		city = *f.City
	}
	if suffix == "_city" {
		args = append(args, city, start, end, city, start, end)
	}
	if suffix == "_asn" {
		args = append(args,
			asn, start, end,
			asn, start, end,
			asn, start, end,
			asn, start, end,
		)
	} else {
		args = append(args, asn, asn, asn, asn, asn)
	}
	args = append(args,
		reputation, repMode, reputation, reputation, repMode, reputation, reputation,
	)
	args = append(args, geoFilterArgs(f, suffix)...)
	args = append(args, sampled, sampled)
	return args
}

// geoFilterArgs binds city, region, and the coordinate box.
// suffix _city omits the generic city predicate because that variant
// already binds the indexed city equality.
func geoFilterArgs(f Filter, suffix string) []any {
	city, region := "", ""
	if f.City != nil {
		city = *f.City
	}
	if f.Region != nil {
		region = *f.Region
	}
	args := make([]any, 0, 23)
	if suffix != "_city" {
		args = append(args, city, city, city)
	}
	args = append(args, region, region, region)
	return append(args, bboxArgs(f)...)
}

// bboxArgs binds the coordinate box for the source end and then the destination end.
// A nil bound is unset. The box is off when every bound is nil.
func bboxArgs(f Filter) []any {
	set := 0
	if f.MinLat != nil || f.MaxLat != nil || f.MinLon != nil || f.MaxLon != nil {
		set = 1
	}
	side := []any{set}
	for _, bound := range []*float64{f.MinLat, f.MaxLat, f.MinLon, f.MaxLon} {
		if bound == nil {
			side = append(side, 0, 0.0)
			continue
		}
		side = append(side, 1, *bound)
	}
	out := append([]any{}, side...)
	return append(out, side[1:]...)
}

// listFlowSideArgs binds one UNION branch of a list_flows variant.
// Those branches use a single equality instead of the aggregation IN lookup.
func listFlowSideArgs(f Filter, suffix string, start, end int64) []any {
	if suffix != "_port" && suffix != "_country" && suffix != "_city" && suffix != "_asn" {
		return flowSideArgs(f, suffix, true, start, end)
	}
	src, dst := "", ""
	if f.Src != nil {
		src = f.Src.String()
	}
	if f.Dst != nil {
		dst = f.Dst.String()
	}
	port, srcPort, dstPort := -1, -1, -1
	if f.Port != nil {
		port = int(*f.Port)
	}
	if f.SrcPort != nil {
		srcPort = int(*f.SrcPort)
	}
	if f.DstPort != nil {
		dstPort = int(*f.DstPort)
	}
	protoMode, proto := 0, 0
	if f.noProtocol {
		protoMode = 1
	} else if f.Proto != nil {
		protoMode = 2
		proto = int(*f.Proto)
	}
	exporter := ""
	if f.Exporter != nil {
		exporter = f.Exporter.String()
	}
	country := ""
	if f.Country != nil {
		country = *f.Country
	}
	asn := int64(-1)
	if f.ASN != nil {
		asn = int64(*f.ASN)
	}
	reputation := ""
	repMode := 0
	if f.Reputation != nil {
		reputation = *f.Reputation
		repMode = 1
	}
	sampled := -1
	if f.Sampled != nil {
		sampled = boolInt(*f.Sampled)
	}
	args := []any{src, src, dst, dst}
	if suffix == "_port" {
		args = append(args, port, srcPort, srcPort, dstPort, dstPort)
	} else {
		args = append(args, port, port, port, srcPort, srcPort, dstPort, dstPort)
	}
	args = append(args, protoMode, protoMode, protoMode, proto, exporter, exporter)
	if suffix == "_country" {
		args = append(args, country)
	} else if suffix != "_city" {
		args = append(args, country, country, country)
	}
	if suffix == "_city" {
		city := ""
		if f.City != nil {
			city = *f.City
		}
		args = append(args, city)
	}
	if suffix == "_asn" {
		args = append(args, asn)
	} else {
		args = append(args, asn, asn, asn, asn, asn)
	}
	args = append(args,
		reputation, repMode, reputation, reputation, repMode, reputation, reputation,
	)
	args = append(args, geoFilterArgs(f, suffix)...)
	args = append(args, sampled, sampled)
	return args
}

func flowRangeArgsFor(f Filter, suffix string, repSubstr bool) []any {
	start, end := f.Start.UnixMilli(), f.End.UnixMilli()
	args := []any{start, end}
	return append(args, flowSideArgs(f, suffix, repSubstr, start, end)...)
}

// listFlowsArgs binds list_flows or one of its variants.
// Port, country, city, and ASN variants are a UNION of two or four branches, and
// each branch repeats the window, the other filters, and the cursor.
func listFlowsArgs(f Filter, suffix string, cursorSet int, cur keyCursor, lim int) []any {
	start, end := f.Start.UnixMilli(), f.End.UnixMilli()
	cursor := []any{cursorSet, cur.ms, cur.ms, cur.id}
	if suffix != "_port" && suffix != "_country" && suffix != "_city" && suffix != "_asn" {
		args := []any{start, end}
		args = append(args, flowSideArgs(f, suffix, true, start, end)...)
		args = append(args, cursor...)
		return append(args, lim)
	}
	branches := 2
	if suffix == "_asn" {
		branches = 4
	}
	side := listFlowSideArgs(f, suffix, start, end)
	args := make([]any, 0, branches*(2+len(side)+len(cursor)+1)+1)
	for i := 0; i < branches; i++ {
		args = append(args, start, end)
		args = append(args, side...)
		args = append(args, cursor...)
		args = append(args, lim)
	}
	return append(args, lim)
}
