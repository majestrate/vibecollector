package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Filter is the parsed query. The API fills it from the URL. Query does not
// read an http.Request. A nil pointer means that filter is unset.
// Start and End are the absolute window. TZ is the label. Day is YYYY-MM-DD
// or empty. By is "src" or "dst" for talkers. Limit 0 means the route default.
// Cursor is the raw keyset string, not a SQL fragment.
// Port matches either side. SrcPort and DstPort are exact. Any of the three,
// including Port together with SrcPort or DstPort, is unsupported on every
// rollup route. The flows fallback and the flows route bind all three.
// Reputation on the reputation route is category equality. On the flows
// route the same string is a case-sensitive substring. There is no second flag.
// Country, City, and Region match either end. MinLat, MaxLat, MinLon, and MaxLon
// keep a flow when either end has both coordinates inside the set bounds.
// City, Region, and a coordinate bound are unsupported on every rollup route.
// IntervalN and IntervalUnit quantize timeseries samples. Other routes ignore
// them. A zero N with an empty unit keeps the native grain.
// MovingAverage replaces each quantized bucket with the rounded mean of the
// native samples inside it. AverageSpeed replaces each bucket with octets per
// second and packets per second. RootMeanSquare replaces each bucket with the
// square root of the mean square of those samples. Each requires an interval.
// Other routes ignore them. More than one of them is ErrBadFilter.
type Filter struct {
	Start, End time.Time
	TZ         string
	Day        string
	Src, Dst   *netip.Addr
	Port       *uint16
	SrcPort    *uint16
	DstPort    *uint16
	Proto      *uint8
	Exporter   *netip.Addr
	Country    *string
	City       *string
	Region     *string
	MinLat     *float64
	MaxLat     *float64
	MinLon     *float64
	MaxLon     *float64
	ASN        *uint32
	Reputation *string
	Sampled    *bool
	By         string
	Limit      int
	Cursor     string
	// IntervalN is the timeseries bucket count. Zero means the native grain.
	// IntervalUnit is "m", "h", or "d" when IntervalN is set, and empty otherwise.
	// Minutes are 1–1440 and hours are 1–24, aligned to local midnight in TZ.
	// Days are 1–366 civil days in TZ, grouped from 1970-01-01.
	IntervalN    int
	IntervalUnit string
	// MovingAverage is the timeseries mean inside each quantized bucket.
	// Empty native slots in the bucket count as zero. The mean rounds to the
	// nearest integer, and a half rounds up. It is false when the points stay
	// sums. True with an unset interval is ErrBadFilter.
	MovingAverage bool
	// AverageSpeed is the timeseries rate over each quantized bucket.
	// Octets and packets are divided by the bucket's overlap with the window.
	// The rate rounds to the nearest thousandth, and a half rounds up.
	// True with an unset interval, or together with MovingAverage or
	// RootMeanSquare, is ErrBadFilter.
	AverageSpeed bool
	// RootMeanSquare is the timeseries root mean square inside each quantized bucket.
	// Each native sample is squared. Empty slots in the overlap of the bucket and
	// the requested window count as zero. The square root of that mean rounds to
	// the nearest integer, and a half rounds up.
	// True with an unset interval, or together with MovingAverage or AverageSpeed,
	// is ErrBadFilter.
	RootMeanSquare bool

	// noProtocol is the timeseries sentinel ip_proto -1.
	// *uint8 cannot store it. SetNoProtocol sets this and clears Proto.
	noProtocol bool
	// boundaryAdjusted is echoed on the range. The API sets it after CalendarDay.
	boundaryAdjusted bool
}

// SetNoProtocol selects rows whose protocol was absent.
// The timeseries rollup stores that as ip_proto -1. Proto is cleared.
// *uint8 cannot represent that sentinel.
func (f *Filter) SetNoProtocol() {
	f.Proto = nil
	f.noProtocol = true
}

// SetBoundaryAdjusted records that CalendarDay moved a skipped civil time.
// Query copies it onto Range. It does not change which rows match.
func (f *Filter) SetBoundaryAdjusted(v bool) {
	f.boundaryAdjusted = v
}

// FilterError is the 400 the API encodes as filter_outside_raw.
// RawAvailableFrom is the oldest receive time still inside raw retention.
type FilterError struct {
	RawAvailableFrom time.Time
}

// Error returns the stable code "filter_outside_raw".
func (e *FilterError) Error() string { return "filter_outside_raw" }

// ErrQueryTimeout is the 503 the API encodes as query_timeout.
// Flows, Timeseries, Talkers, ASNs, Reputation, Geo, and Exporters each
// return it when ctx is canceled or hits the deadline. The result is empty.
// It is not a partial body. Any other non-nil error from those methods is
// the database error from the driver, or ErrBadFilter. FilterError is
// separate and is not a database error.
var ErrQueryTimeout = errors.New("query_timeout")

// ErrBadFilter means a limit, cursor, or talker direction cannot be applied.
// The API encodes it as bad_range. It is not cached.
var ErrBadFilter = errors.New("bad_filter")

// Query reads stored aggregates and raw flows through the statements prepared
// at Open. Methods take a context the API creates with a 5-second timeout.
// They bind every filter value. They do not interpolate the cursor or the
// filter into SQL text.
type Query struct {
	db *DB
}

// NewQuery stores the pool. A nil db, or a db whose statements were not
// prepared, returns ErrNilDep. raw_available_from is computed from the
// retention Open recorded on db.
func NewQuery(db *DB) (*Query, error) {
	if db == nil || db.stmts == nil {
		return nil, fmt.Errorf("%w: db", ErrNilDep)
	}
	return &Query{db: db}, nil
}

// Range is the window every range response echoes, including flows.
// Start and End are the half-open UTC window. TZ is the IANA label, UTC when
// the client omitted it. BoundaryAdjusted is true when a skipped civil time
// was moved to the next valid instant.
type Range struct {
	Start            time.Time
	End              time.Time
	TZ               string
	BoundaryAdjusted bool
}

// FlowPage is one keyset page of raw flows. Source is always the flows table.
// NextCursor is empty when there is no next page.
type FlowPage struct {
	Range
	RawAvailableFrom time.Time
	Truncated        bool
	Flows            []FlowRow
	NextCursor       string
}

// FlowRow is one stored flow. Optional pointers are nil when the column is NULL.
// Packets and Octets are the exported counters. They are not multiplied by N.
// SrcASN and DstASN are outcome kinds. SrcASNNumber and SrcASNName are set only
// when SrcASN is value and the stored number fits in uint32. The destination
// fields follow the same rule. An empty name means the organization column is null.
type FlowRow struct {
	ID                 int64
	Start, End         time.Time
	Exporter           string
	Domain             int64
	Version            int
	Src, Dst           string
	SrcPort, DstPort   *int
	Proto              *int
	Packets, Octets    uint64
	CounterSemantics   string
	OctetSemantics     string
	FlowDirection      *int
	Sampled            bool
	SamplingInterval   *int64
	SamplingAlgorithm  *int
	ClockClamped       bool
	BGPSrcAS, BGPDstAS *int64
	SrcScope, DstScope string
	SrcGeo, DstGeo     string
	SrcCountry         string
	SrcRegion          string
	SrcCity            string
	SrcLat, SrcLon     *float64
	DstCountry         string
	DstRegion          string
	DstCity            string
	DstLat, DstLon     *float64
	SrcASN, DstASN     string
	SrcASNNumber       *uint32
	DstASNNumber       *uint32
	SrcASNName         string
	DstASNName         string
	SrcRep, DstRep     string
}

// Timeseries is sampled and unsampled traffic as separate series.
// Source is "rollup" or "flows". Grain is the summed bucket width.
// It is "1m" or "1h" when the request left the interval unset, and the
// requested width otherwise. A request finer than the native grain is
// reported as that grain.
// MovingAverage is true when each point is the rounded mean of the native
// samples inside its bucket. AverageSpeed is true when OctetRate and
// PacketRate are octets per second and packets per second. RootMeanSquare
// is true when each point is the rounded root mean square of those samples.
// All three false means each point is the bucket sum.
type Timeseries struct {
	Range
	Source         string
	Grain          string
	MovingAverage  bool
	AverageSpeed   bool
	RootMeanSquare bool
	Series         []Series
}

// Series is one sampled value. Points are ordered by time.
type Series struct {
	Sampled bool
	Points  []Point
}

// Point is one bucket. Octets and Packets are the bucket sum, the rounded
// mean, or the rounded root mean square. They are exported counts, not
// estimates, and they are not multiplied by the sampling interval.
// Nil means zero. OctetRate and PacketRate are set when the timeseries
// average speed is on. They are decimal octets per second and packets per
// second, with at most three fractional digits. Empty means Octets and
// Packets are the values.
type Point struct {
	T                     time.Time
	Octets, Packets       *big.Int
	OctetRate, PacketRate string
}

// Talkers is one direction, ranked by octets.
// OtherOctets is the sum of '*' rows and does not overlap a listed address.
// Approximate is true when that remainder is non-zero.
type Talkers struct {
	Range
	Source      string
	Grain       string
	By          string
	Approximate bool
	OtherOctets uint64
	Rows        []TalkerRow
}

// TalkerRow is one address. Flows is the flow count for that address.
type TalkerRow struct {
	Addr            string
	Octets, Packets uint64
	Flows           uint64
}

// ASNs is the ASN breakdown. Rows with ASN -1 are the overflow sentinel.
type ASNs struct {
	Range
	Source string
	Grain  string
	Rows   []ASNRow
}

// ASNRow is one ASN, direction, and from-export bit.
// FromExport true means the export BGP AS.
type ASNRow struct {
	ASN             int64
	Name            string
	Direction       string
	FromExport      bool
	Octets, Packets uint64
	Flows           uint64
}

// Reputation is reputation hits. OtherOctets is the addr '*' remainder.
type Reputation struct {
	Range
	Source      string
	Grain       string
	Approximate bool
	OtherOctets uint64
	Rows        []RepRow
}

// RepRow is one address and category. Category equality selected it on the rollup.
type RepRow struct {
	Direction, Addr, Category string
	Octets, Packets           uint64
	Flows                     uint64
}

// Geo is countries and at most 100 paths. BytesAre is "endpoint_touch".
// The flat map and the globe both use this result. Geo does not know which one called.
type Geo struct {
	Range
	Source       string
	BytesAre     string
	Approximate  bool
	Countries    []GeoCountry
	Paths        []GeoPath
	PathCap      int
	PathsOmitted int64
	OtherOctets  uint64
}

// GeoCountry is one ISO country total. ISOA2 is the alpha-2 code.
// The API fills the numeric id string when it encodes the body.
type GeoCountry struct {
	ISOA2           string
	Octets, Packets uint64
	Flows           uint64
}

// GeoPath is one directed pair of places.
type GeoPath struct {
	Src, Dst        GeoPlace
	Octets, Packets uint64
	Flows           uint64
}

// GeoPlace is a country, city, or coordinate. HasCoord is false for a country.
type GeoPlace struct {
	Kind         string
	ISOA2        string
	Region, City string
	Lat, Lon     float64
	HasCoord     bool
}

// ExporterRow is one durable exporter. It has no flow filter and no range.
type ExporterRow struct {
	Exporter        string
	Domain          int64
	Version         int
	LastSeen        time.Time
	Packets         uint64
	Flows           uint64
	Malformed       uint64
	MissingTemplate uint64
	GapFlows        uint64
	GapPackets      uint64
	GapRecords      uint64
}

const (
	flowPageDefault = 100
	flowPageMax     = 500
	topLimitDefault = 100
	topLimitMax     = 100
	geoPathCap      = 100
)

// Flows returns one keyset page. Source is always the flows table.
// Port, SrcPort, and DstPort are bound when set. Reputation is a substring.
// A range that starts before raw retention returns an empty page and
// RawAvailableFrom set, not FilterError. The page still echoes Start, End,
// TZ, and BoundaryAdjusted. A canceled ctx returns ErrQueryTimeout.
// ErrBadFilter means the limit or the cursor cannot be applied.
// Any other failure is the database error. The cursor on the page is empty
// when there is no next page.
func (q *Query) Flows(ctx context.Context, f Filter) (FlowPage, error) {
	page := FlowPage{Range: echoRange(f), Flows: []FlowRow{}}
	if err := q.ready(ctx); err != nil {
		return page, err
	}
	page.RawAvailableFrom = q.rawFrom()
	lim, err := pageLimit(f.Limit, flowPageDefault, flowPageMax)
	if err != nil {
		return page, err
	}
	cur, err := parseCursor(f.Cursor)
	if err != nil {
		return page, err
	}
	if f.Start.Before(page.RawAvailableFrom) {
		page.Truncated = true
		return page, nil
	}
	cursorSet := 0
	if cur.set {
		// The cursor string is decoded to two integers. Those integers are bound.
		cursorSet = 1
	}
	suffix := flowReadSuffix(f)
	args := listFlowsArgs(f, suffix, cursorSet, cur, lim+1)
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listFlowsReads.stmt(f), args...)
	if err != nil {
		return page, mapErr(ctx, err)
	}
	defer rows.Close()
	var prevMS, prevID int64
	for rows.Next() {
		row, ms, id, err := scanFlow(rows)
		if err != nil {
			return page, mapErr(ctx, err)
		}
		if len(page.Flows) == lim {
			page.NextCursor = encodeCursor(prevMS, prevID)
			break
		}
		page.Flows = append(page.Flows, row)
		prevMS, prevID = ms, id
	}
	if err := rows.Err(); err != nil {
		return page, mapErr(ctx, err)
	}
	return page, nil
}

// Timeseries returns sampled and unsampled as separate series.
// Native filters are exporter, proto, and sampled. Port, SrcPort, and
// DstPort are unsupported, as is every other non-native filter. Any
// unsupported filter aggregates flows when f.Start is inside raw retention
// and sets Source to "flows". Otherwise it returns FilterError. It does not
// add the two series together and it does not multiply by N.
// IntervalN and IntervalUnit sum those samples into civil buckets in f.TZ.
// An unset interval keeps the native grain and omits empty buckets.
// A set interval includes a zero point for every bucket in the window when
// any sample matched. A width finer than the native grain uses that grain.
// MovingAverage then replaces each bucket with the rounded mean of the native
// samples inside it. Empty native slots count as zero. A half rounds up.
// AverageSpeed instead replaces each bucket with octets per second and packets
// per second over the bucket's overlap with the window, rounded to the nearest
// thousandth. RootMeanSquare instead replaces each bucket with the square root
// of the mean square of the native samples inside it, rounded to the nearest
// integer. Any of these with an unset interval is ErrBadFilter, as is more
// than one of them together.
// ErrBadFilter means the interval cannot be applied.
// A canceled ctx returns ErrQueryTimeout. Any other failure is the database error.
func (q *Query) Timeseries(ctx context.Context, f Filter) (Timeseries, error) {
	out := Timeseries{Range: echoRange(f), Series: []Series{}}
	if err := q.ready(ctx); err != nil {
		return out, err
	}
	if timeseriesUnsupported(f) {
		if fe := q.outside(f.Start); fe != nil {
			return out, fe
		}
		out.Source = "flows"
		out.Grain = "1m"
		return q.timeseriesFlows(ctx, f, out)
	}
	out.Source = "rollup"
	out.Grain = grainOf(f.Start, f.End, "rollup")
	return q.timeseriesRollup(ctx, f, out)
}

// Talkers returns one direction. Native filters are By and an address only
// when it matches By. Port, SrcPort, and DstPort are unsupported. The
// fallback and FilterError rules match Timeseries. A canceled ctx returns
// ErrQueryTimeout. ErrBadFilter means By or Limit cannot be applied.
// Any other failure is the database error.
func (q *Query) Talkers(ctx context.Context, f Filter) (Talkers, error) {
	by, err := talkerBy(f.By)
	out := Talkers{Range: echoRange(f), Grain: "1m", By: by, Rows: []TalkerRow{}}
	if err != nil {
		return out, err
	}
	if err := q.ready(ctx); err != nil {
		return out, err
	}
	lim, err := pageLimit(f.Limit, topLimitDefault, topLimitMax)
	if err != nil {
		return out, err
	}
	if talkersUnsupported(f) {
		if fe := q.outside(f.Start); fe != nil {
			return out, fe
		}
		out.Source = "flows"
		return q.talkersFlows(ctx, f, by, lim, out)
	}
	out.Source = "rollup"
	return q.talkersRollup(ctx, f, by, lim, out)
}

// ASNs returns the ASN breakdown. The native filter is ASN. Port, SrcPort,
// and DstPort are unsupported. The fallback and FilterError rules match
// Timeseries. A canceled ctx returns ErrQueryTimeout. ErrBadFilter means
// Limit cannot be applied. Any other failure is the database error.
func (q *Query) ASNs(ctx context.Context, f Filter) (ASNs, error) {
	out := ASNs{Range: echoRange(f), Grain: "1m", Rows: []ASNRow{}}
	if err := q.ready(ctx); err != nil {
		return out, err
	}
	lim, err := pageLimit(f.Limit, topLimitDefault, topLimitMax)
	if err != nil {
		return out, err
	}
	if asnsUnsupported(f) {
		if fe := q.outside(f.Start); fe != nil {
			return out, fe
		}
		out.Source = "flows"
		return q.asnsFlows(ctx, f, lim, out)
	}
	out.Source = "rollup"
	return q.asnsRollup(ctx, f, lim, out)
}

// Reputation returns reputation hits. f.Reputation is category equality on
// rep_1m. It does not select the flows fallback. A value that equals no
// stored category is an empty rollup, not a raw scan. Substring match is
// only Query.Flows. Other unsupported filters, including Port, SrcPort, and
// DstPort, use the same fallback and FilterError rules as Timeseries.
// A canceled ctx returns ErrQueryTimeout. ErrBadFilter means Limit cannot
// be applied. Any other failure is the database error.
func (q *Query) Reputation(ctx context.Context, f Filter) (Reputation, error) {
	out := Reputation{Range: echoRange(f), Grain: "1m", Rows: []RepRow{}}
	if err := q.ready(ctx); err != nil {
		return out, err
	}
	lim, err := pageLimit(f.Limit, topLimitDefault, topLimitMax)
	if err != nil {
		return out, err
	}
	if repUnsupported(f) {
		if fe := q.outside(f.Start); fe != nil {
			return out, fe
		}
		out.Source = "flows"
		return q.repFlows(ctx, f, lim, out)
	}
	out.Source = "rollup"
	return q.repRollup(ctx, f, lim, out)
}

// Geo returns countries and at most 100 paths. The native filter is country.
// Port, SrcPort, DstPort, source IP, and reputation are not native. The
// fallback and FilterError rules match Timeseries. BytesAre is "endpoint_touch".
// The flat map and the globe both use this result. Geo does not know which one called.
// A canceled ctx returns ErrQueryTimeout. ErrBadFilter means Limit cannot
// be applied. Any other failure is the database error.
func (q *Query) Geo(ctx context.Context, f Filter) (Geo, error) {
	out := Geo{
		Range:     echoRange(f),
		BytesAre:  "endpoint_touch",
		Countries: []GeoCountry{},
		Paths:     []GeoPath{},
		PathCap:   geoPathCap,
	}
	if err := q.ready(ctx); err != nil {
		return out, err
	}
	lim, err := pageLimit(f.Limit, geoPathCap, geoPathCap)
	if err != nil {
		return out, err
	}
	if geoUnsupported(f) {
		if fe := q.outside(f.Start); fe != nil {
			return out, fe
		}
		out.Source = "flows"
		return q.geoFlows(ctx, f, lim, out)
	}
	out.Source = "rollup"
	return q.geoRollup(ctx, f, lim, out)
}

// Exporters returns the exporter table. It has no flow filter and no range.
// A canceled ctx returns ErrQueryTimeout. Any other failure is the database error.
// It does not return FilterError.
func (q *Query) Exporters(ctx context.Context) ([]ExporterRow, error) {
	if err := q.ready(ctx); err != nil {
		return nil, err
	}
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listExporters)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	out := []ExporterRow{}
	for rows.Next() {
		var row ExporterRow
		var seen, packets, flows, malformed, missing, gapF, gapP, gapR int64
		if err := rows.Scan(&row.Exporter, &row.Domain, &row.Version, &seen,
			&packets, &flows, &malformed, &missing, &gapF, &gapP, &gapR); err != nil {
			return nil, mapErr(ctx, err)
		}
		row.LastSeen = time.UnixMilli(seen).UTC()
		row.Packets = u64(packets)
		row.Flows = u64(flows)
		row.Malformed = u64(malformed)
		row.MissingTemplate = u64(missing)
		row.GapFlows = u64(gapF)
		row.GapPackets = u64(gapP)
		row.GapRecords = u64(gapR)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func (q *Query) ready(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrQueryTimeout
	}
	return nil
}

func mapErr(ctx context.Context, err error) error {
	if err == nil {
		if ctx.Err() != nil {
			return ErrQueryTimeout
		}
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return ErrQueryTimeout
	}
	return err
}

func (q *Query) rawFrom() time.Time {
	return time.Now().UTC().Add(-q.db.rawRetention)
}

func (q *Query) outside(start time.Time) *FilterError {
	from := q.rawFrom()
	if start.Before(from) {
		return &FilterError{RawAvailableFrom: from}
	}
	return nil
}

func echoRange(f Filter) Range {
	tz := f.TZ
	if tz == "" {
		tz = "UTC"
	}
	return Range{Start: f.Start.UTC(), End: f.End.UTC(), TZ: tz, BoundaryAdjusted: f.boundaryAdjusted}
}

func pageLimit(n, def, max int) (int, error) {
	if n == 0 {
		return def, nil
	}
	if n < 0 || n > max {
		return 0, ErrBadFilter
	}
	return n, nil
}

func talkerBy(by string) (string, error) {
	switch by {
	case "", "src":
		return "src", nil
	case "dst":
		return "dst", nil
	default:
		return "", ErrBadFilter
	}
}

func grainOf(start, end time.Time, source string) string {
	if source == "flows" || end.Sub(start) <= 7*24*time.Hour {
		return "1m"
	}
	return "1h"
}

func u64(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

type keyCursor struct {
	set    bool
	ms, id int64
}

func parseCursor(s string) (keyCursor, error) {
	if s == "" {
		return keyCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return keyCursor{}, ErrBadFilter
	}
	a, b, ok := strings.Cut(string(raw), ",")
	if !ok {
		return keyCursor{}, ErrBadFilter
	}
	ms, err := strconv.ParseInt(a, 10, 64)
	if err != nil || strconv.FormatInt(ms, 10) != a {
		return keyCursor{}, ErrBadFilter
	}
	id, err := strconv.ParseInt(b, 10, 64)
	if err != nil || strconv.FormatInt(id, 10) != b {
		return keyCursor{}, ErrBadFilter
	}
	return keyCursor{set: true, ms: ms, id: id}, nil
}

func encodeCursor(ms, id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%d,%d", ms, id)))
}

func timeseriesRollupArgs(f Filter) []any {
	exporter := ""
	if f.Exporter != nil {
		exporter = f.Exporter.String()
	}
	protoMode, proto := 0, 0
	if f.noProtocol {
		protoMode = 1
	} else if f.Proto != nil {
		protoMode = 2
		proto = int(*f.Proto)
	}
	sampled := -1
	if f.Sampled != nil {
		sampled = boolInt(*f.Sampled)
	}
	return []any{
		f.Start.UnixMilli(), f.End.UnixMilli(),
		exporter, exporter,
		protoMode, protoMode, protoMode, proto,
		sampled, sampled,
	}
}

func portSet(f Filter) bool {
	return f.Port != nil || f.SrcPort != nil || f.DstPort != nil
}

func geoPlaceFilter(f Filter) bool {
	return f.City != nil || f.Region != nil || f.MinLat != nil || f.MaxLat != nil || f.MinLon != nil || f.MaxLon != nil
}

func timeseriesUnsupported(f Filter) bool {
	return f.Src != nil || f.Dst != nil || portSet(f) || f.Country != nil || geoPlaceFilter(f) || f.ASN != nil || f.Reputation != nil
}

func talkersUnsupported(f Filter) bool {
	if portSet(f) || f.Proto != nil || f.noProtocol || f.Exporter != nil || f.Country != nil || geoPlaceFilter(f) || f.ASN != nil || f.Reputation != nil || f.Sampled != nil {
		return true
	}
	by := f.By
	if by == "" {
		by = "src"
	}
	if f.Src != nil && f.Dst != nil {
		return true
	}
	if by == "src" && f.Dst != nil {
		return true
	}
	if by == "dst" && f.Src != nil {
		return true
	}
	return false
}

func asnsUnsupported(f Filter) bool {
	return f.Src != nil || f.Dst != nil || portSet(f) || f.Proto != nil || f.noProtocol || f.Exporter != nil || f.Country != nil || geoPlaceFilter(f) || f.Reputation != nil || f.Sampled != nil
}

func repUnsupported(f Filter) bool {
	return f.Src != nil || f.Dst != nil || portSet(f) || f.Proto != nil || f.noProtocol || f.Exporter != nil || f.Country != nil || geoPlaceFilter(f) || f.ASN != nil || f.Sampled != nil
}

func geoUnsupported(f Filter) bool {
	return f.Src != nil || f.Dst != nil || portSet(f) || f.Proto != nil || f.noProtocol || f.Exporter != nil || geoPlaceFilter(f) || f.ASN != nil || f.Reputation != nil || f.Sampled != nil
}

func (q *Query) timeseriesRollup(ctx context.Context, f Filter, out Timeseries) (Timeseries, error) {
	stmt := q.db.stmts.timeseriesRollup1m
	if out.Grain == "1h" && !needsSubHourRollup(f) {
		stmt = q.db.stmts.timeseriesRollup1h
	}
	pts, err := q.scanPoints(ctx, stmt, timeseriesRollupArgs(f)...)
	if err != nil {
		return out, err
	}
	return finishTimeseries(out, f, pts)
}

func needsSubHourRollup(f Filter) bool {
	if f.IntervalN <= 0 || f.TZ == "" || f.TZ == "UTC" {
		return false
	}
	loc, err := time.LoadLocation(f.TZ)
	if err != nil {
		return false
	}
	_, offStart := f.Start.In(loc).Zone()
	_, offEnd := f.End.In(loc).Zone()
	return offStart%3600 != 0 || offEnd%3600 != 0
}

func (q *Query) timeseriesFlows(ctx context.Context, f Filter, out Timeseries) (Timeseries, error) {
	suffix := flowReadSuffix(f)
	pts, err := q.scanPoints(ctx, q.db.stmts.timeseriesFlowsReads.stmt(f), flowRangeArgsFor(f, suffix, true)...)
	if err != nil {
		return out, err
	}
	return finishTimeseries(out, f, pts)
}

// finishTimeseries quantizes pts and records which bucket computation was applied.
// f is the request. out.Grain is the native grain the quantizer may raise.
// MovingAverage, AverageSpeed, and RootMeanSquare are false when the points stay sums.
// ErrBadFilter means the interval or the requested computation cannot be applied.
func finishTimeseries(out Timeseries, f Filter, pts []pt) (Timeseries, error) {
	var err error
	out.Series, out.Grain, err = quantizeSeries(pts, f, out.Grain)
	if err != nil {
		return out, err
	}
	out.MovingAverage = f.MovingAverage
	out.AverageSpeed = f.AverageSpeed
	out.RootMeanSquare = f.RootMeanSquare
	return out, nil
}

type pt struct {
	t       time.Time
	sampled bool
	octets  uint64
	packets uint64
}

// u64Count is n as an arbitrary-precision count.
func u64Count(n uint64) *big.Int {
	return new(big.Int).SetUint64(n)
}

func (q *Query) scanPoints(ctx context.Context, stmt *sql.Stmt, args ...any) ([]pt, error) {
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	var out []pt
	for rows.Next() {
		var b, sampled, packets, octets int64
		if err := rows.Scan(&b, &sampled, &packets, &octets); err != nil {
			return nil, mapErr(ctx, err)
		}
		out = append(out, pt{t: time.UnixMilli(b).UTC(), sampled: sampled != 0, octets: u64(octets), packets: u64(packets)})
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func seriesFrom(pts []pt, sampled *bool) []Series {
	one := func(want bool) Series {
		s := Series{Sampled: want, Points: []Point{}}
		for _, p := range pts {
			if p.sampled == want {
				s.Points = append(s.Points, Point{T: p.t, Octets: u64Count(p.octets), Packets: u64Count(p.packets)})
			}
		}
		return s
	}
	if sampled != nil {
		return []Series{one(*sampled)}
	}
	return []Series{one(false), one(true)}
}

func (q *Query) talkersRollup(ctx context.Context, f Filter, by string, lim int, out Talkers) (Talkers, error) {
	addr := ""
	if by == "src" && f.Src != nil {
		addr = f.Src.String()
	}
	if by == "dst" && f.Dst != nil {
		addr = f.Dst.String()
	}
	rows, err := q.scanTalkers(ctx, q.db.stmts.talkersRollup,
		f.Start.UnixMilli(), f.End.UnixMilli(), by, addr, addr, lim)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	other, err := q.oneUint(ctx, q.db.stmts.talkersOther, f.Start.UnixMilli(), f.End.UnixMilli(), by)
	if err != nil {
		return out, err
	}
	out.Approximate = other != 0
	if addr == "" {
		out.OtherOctets = other
	}
	return out, nil
}

func (q *Query) talkersFlows(ctx context.Context, f Filter, by string, lim int, out Talkers) (Talkers, error) {
	suffix := flowReadSuffix(f)
	stmt := q.db.stmts.talkersFlowsSrcReads.stmt(f)
	if by == "dst" {
		stmt = q.db.stmts.talkersFlowsDstReads.stmt(f)
	}
	args := append(flowRangeArgsFor(f, suffix, true), lim)
	rows, err := q.scanTalkers(ctx, stmt, args...)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	return out, nil
}

func (q *Query) scanTalkers(ctx context.Context, stmt *sql.Stmt, args ...any) ([]TalkerRow, error) {
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	out := []TalkerRow{}
	for rows.Next() {
		var row TalkerRow
		var packets, octets, flows int64
		if err := rows.Scan(&row.Addr, &packets, &octets, &flows); err != nil {
			return nil, mapErr(ctx, err)
		}
		row.Packets = u64(packets)
		row.Octets = u64(octets)
		row.Flows = u64(flows)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func (q *Query) asnsRollup(ctx context.Context, f Filter, lim int, out ASNs) (ASNs, error) {
	asn := int64(-1)
	if f.ASN != nil {
		asn = int64(*f.ASN)
	}
	rows, err := q.scanASNs(ctx, q.db.stmts.asnsRollup, f.Start.UnixMilli(), f.End.UnixMilli(), asn, asn, lim)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	return out, nil
}

func (q *Query) asnsFlows(ctx context.Context, f Filter, lim int, out ASNs) (ASNs, error) {
	suffix := flowReadSuffix(f)
	side := flowRangeArgsFor(f, suffix, true)
	asn := int64(-1)
	if f.ASN != nil {
		asn = int64(*f.ASN)
	}
	args := append(append([]any{}, side...), side...)
	args = append(args, asn, asn, lim)
	rows, err := q.scanASNs(ctx, q.db.stmts.asnsFlowsReads.stmt(f), args...)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	return out, nil
}

func (q *Query) scanASNs(ctx context.Context, stmt *sql.Stmt, args ...any) ([]ASNRow, error) {
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	out := []ASNRow{}
	for rows.Next() {
		var row ASNRow
		var from, packets, octets, flows int64
		if err := rows.Scan(&row.ASN, &row.Name, &row.Direction, &from, &packets, &octets, &flows); err != nil {
			return nil, mapErr(ctx, err)
		}
		row.FromExport = from != 0
		row.Packets = u64(packets)
		row.Octets = u64(octets)
		row.Flows = u64(flows)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func (q *Query) repRollup(ctx context.Context, f Filter, lim int, out Reputation) (Reputation, error) {
	cat := ""
	if f.Reputation != nil {
		cat = *f.Reputation
	}
	rows, err := q.scanReps(ctx, q.db.stmts.repRollup, f.Start.UnixMilli(), f.End.UnixMilli(), cat, cat, lim)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	other, err := q.oneUint(ctx, q.db.stmts.repOther, f.Start.UnixMilli(), f.End.UnixMilli())
	if err != nil {
		return out, err
	}
	out.Approximate = other != 0
	if f.Reputation == nil {
		out.OtherOctets = other
	}
	return out, nil
}

func (q *Query) repFlows(ctx context.Context, f Filter, lim int, out Reputation) (Reputation, error) {
	suffix := flowReadSuffix(f)
	side := flowRangeArgsFor(f, suffix, false)
	cat := ""
	if f.Reputation != nil {
		cat = *f.Reputation
	}
	args := append(append([]any{}, side...), cat, cat)
	args = append(args, side...)
	args = append(args, cat, cat, lim)
	rows, err := q.scanReps(ctx, q.db.stmts.repFlowsReads.stmt(f), args...)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	return out, nil
}

func (q *Query) scanReps(ctx context.Context, stmt *sql.Stmt, args ...any) ([]RepRow, error) {
	rows, err := q.db.stmtQuery(ctx, stmt, args...)
	if err != nil {
		return nil, mapErr(ctx, err)
	}
	defer rows.Close()
	out := []RepRow{}
	for rows.Next() {
		var row RepRow
		var packets, octets, flows int64
		if err := rows.Scan(&row.Direction, &row.Addr, &row.Category, &packets, &octets, &flows); err != nil {
			return nil, mapErr(ctx, err)
		}
		row.Packets = u64(packets)
		row.Octets = u64(octets)
		row.Flows = u64(flows)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func (q *Query) geoRollup(ctx context.Context, f Filter, lim int, out Geo) (Geo, error) {
	country := ""
	if f.Country != nil {
		country = *f.Country
	}
	cRows, err := q.db.stmtQuery(ctx, q.db.stmts.geoCountriesRollup,
		f.Start.UnixMilli(), f.End.UnixMilli(), country, country)
	if err != nil {
		return out, mapErr(ctx, err)
	}
	out.Countries, err = scanCountries(ctx, cRows)
	if err != nil {
		return out, err
	}
	pRows, err := q.db.stmtQuery(ctx, q.db.stmts.geoPathsRollup,
		f.Start.UnixMilli(), f.End.UnixMilli(), country, country, country)
	if err != nil {
		return out, mapErr(ctx, err)
	}
	paths, err := scanPaths(ctx, pRows)
	if err != nil {
		return out, err
	}
	other, pairs, err := q.otherPaths(ctx, f.Start, f.End)
	if err != nil {
		return out, err
	}
	out.Approximate = other != 0
	out.Paths, out.PathsOmitted, out.OtherOctets = capPaths(paths, lim, pairs, other, country == "")
	return out, nil
}

func (q *Query) geoFlows(ctx context.Context, f Filter, lim int, out Geo) (Geo, error) {
	// Country is applied per end below so a peer country is not listed.
	saved := f.Country
	f.Country = nil
	suffix := flowReadSuffix(f)
	side := flowRangeArgsFor(f, suffix, true)
	f.Country = saved
	country := ""
	if saved != nil {
		country = *saved
	}
	args := append(append([]any{}, side...), country, country)
	args = append(args, side...)
	args = append(args, country, country)
	cRows, err := q.db.stmtQuery(ctx, q.db.stmts.geoCountriesFlowsReads[suffix], args...)
	if err != nil {
		return out, mapErr(ctx, err)
	}
	out.Countries, err = scanCountries(ctx, cRows)
	if err != nil {
		return out, err
	}
	pargs := append(append([]any{}, side...), country, country, country)
	pRows, err := q.db.stmtQuery(ctx, q.db.stmts.geoPathsFlowsReads[suffix], pargs...)
	if err != nil {
		return out, mapErr(ctx, err)
	}
	paths, err := scanPaths(ctx, pRows)
	if err != nil {
		return out, err
	}
	out.Paths, out.PathsOmitted, out.OtherOctets = capPaths(paths, lim, 0, 0, false)
	return out, nil
}

// rowScan is the cursor a query method walks. Close releases the shared slot.
type rowScan interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

func scanCountries(ctx context.Context, rows rowScan) ([]GeoCountry, error) {
	defer rows.Close()
	out := []GeoCountry{}
	for rows.Next() {
		var c GeoCountry
		var packets, octets, flows int64
		if err := rows.Scan(&c.ISOA2, &packets, &octets, &flows); err != nil {
			return nil, mapErr(ctx, err)
		}
		c.Packets = u64(packets)
		c.Octets = u64(octets)
		c.Flows = u64(flows)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func scanPaths(ctx context.Context, rows rowScan) ([]GeoPath, error) {
	defer rows.Close()
	out := []GeoPath{}
	for rows.Next() {
		var srcKind, dstKind, srcCC, dstCC, srcReg, dstReg, srcCity, dstCity string
		var srcLat, srcLon, dstLat, dstLon sql.NullFloat64
		var packets, octets, flows int64
		if err := rows.Scan(&srcKind, &dstKind, &srcCC, &dstCC, &srcReg, &dstReg, &srcCity, &dstCity,
			&srcLat, &srcLon, &dstLat, &dstLon, &packets, &octets, &flows); err != nil {
			return nil, mapErr(ctx, err)
		}
		out = append(out, GeoPath{
			Src:     makePlace(srcKind, srcCC, srcReg, srcCity, srcLat, srcLon),
			Dst:     makePlace(dstKind, dstCC, dstReg, dstCity, dstLat, dstLon),
			Packets: u64(packets),
			Octets:  u64(octets),
			Flows:   u64(flows),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(ctx, err)
	}
	return out, nil
}

func makePlace(kind, country, region, city string, lat, lon sql.NullFloat64) GeoPlace {
	p := GeoPlace{Kind: kind, ISOA2: country}
	if kind == "city" {
		p.City = city
		if region != "" {
			p.Region = region
		}
	}
	if (kind == "city" || kind == "coord") && lat.Valid && lon.Valid {
		p.Lat = round1(lat.Float64)
		p.Lon = round1(lon.Float64)
		p.HasCoord = true
	}
	return p
}

func (q *Query) otherPaths(ctx context.Context, start, end time.Time) (octets uint64, pairs int64, err error) {
	var o, p sql.NullInt64
	err = q.db.stmtQueryRow(ctx, q.db.stmts.geoPathOther, start.UnixMilli(), end.UnixMilli()).Scan(&o, &p)
	if err != nil {
		return 0, 0, mapErr(ctx, err)
	}
	return u64(o.Int64), p.Int64, nil
}

// capPaths keeps the busiest lim paths. pairs and other are the in-memory prune.
// includeOther is false when a country filter makes the prune unattributable.
func capPaths(paths []GeoPath, lim int, pairs int64, other uint64, includeOther bool) ([]GeoPath, int64, uint64) {
	omitted := pairs
	extra := other
	if !includeOther {
		omitted = 0
		extra = 0
	}
	if lim > len(paths) {
		lim = len(paths)
	}
	for _, p := range paths[lim:] {
		omitted++
		extra += p.Octets
	}
	if paths == nil {
		paths = []GeoPath{}
	}
	return paths[:lim], omitted, extra
}

func (q *Query) oneUint(ctx context.Context, stmt *sql.Stmt, args ...any) (uint64, error) {
	var n sql.NullInt64
	if err := q.db.stmtQueryRow(ctx, stmt, args...).Scan(&n); err != nil {
		return 0, mapErr(ctx, err)
	}
	return u64(n.Int64), nil
}

func scanFlow(rows rowScan) (FlowRow, int64, int64, error) {
	var row FlowRow
	var startMS, endMS int64
	var srcPort, dstPort, proto, dir, interval, algo sql.NullInt64
	var packets, octets int64
	var sampled, clamped int64
	var bgpSrc, bgpDst, srcASN, dstASN sql.NullInt64
	var srcName, dstName sql.NullString
	var srcCountry, srcRegion, srcCity, dstCountry, dstRegion, dstCity sql.NullString
	var srcLat, srcLon, dstLat, dstLon sql.NullFloat64
	err := rows.Scan(&row.ID, &startMS, &endMS, &row.Exporter, &row.Domain, &row.Version, &row.Src, &row.Dst,
		&srcPort, &dstPort, &proto, &packets, &octets, &row.CounterSemantics, &row.OctetSemantics,
		&dir, &sampled, &interval, &algo, &clamped, &bgpSrc, &bgpDst, &row.SrcScope, &row.DstScope,
		&row.SrcGeo, &row.DstGeo, &row.SrcASN, &row.DstASN, &row.SrcRep, &row.DstRep,
		&srcASN, &srcName, &dstASN, &dstName,
		&srcCountry, &srcRegion, &srcCity, &srcLat, &srcLon,
		&dstCountry, &dstRegion, &dstCity, &dstLat, &dstLon)
	if err != nil {
		return FlowRow{}, 0, 0, err
	}
	row.Start = time.UnixMilli(startMS).UTC()
	row.End = time.UnixMilli(endMS).UTC()
	row.Packets = u64(packets)
	row.Octets = u64(octets)
	row.Sampled = sampled != 0
	row.ClockClamped = clamped != 0
	row.SrcPort = nullInt(srcPort)
	row.DstPort = nullInt(dstPort)
	row.Proto = nullInt(proto)
	row.FlowDirection = nullInt(dir)
	row.SamplingAlgorithm = nullInt(algo)
	if interval.Valid {
		v := interval.Int64
		row.SamplingInterval = &v
	}
	if bgpSrc.Valid {
		v := bgpSrc.Int64
		row.BGPSrcAS = &v
	}
	if bgpDst.Valid {
		v := bgpDst.Int64
		row.BGPDstAS = &v
	}
	row.SrcASNNumber, row.SrcASNName = storedASNValue(row.SrcASN, srcASN, srcName)
	row.DstASNNumber, row.DstASNName = storedASNValue(row.DstASN, dstASN, dstName)
	row.SrcCountry, row.SrcRegion, row.SrcCity = srcCountry.String, srcRegion.String, srcCity.String
	row.DstCountry, row.DstRegion, row.DstCity = dstCountry.String, dstRegion.String, dstCity.String
	row.SrcLat, row.SrcLon = coordPair(srcLat, srcLon)
	row.DstLat, row.DstLon = coordPair(dstLat, dstLon)
	return row, startMS, row.ID, nil
}

// coordPair returns both coordinates when each is stored.
// A missing latitude or longitude returns nil, nil.
func coordPair(lat, lon sql.NullFloat64) (*float64, *float64) {
	if !lat.Valid || !lon.Valid {
		return nil, nil
	}
	a, b := lat.Float64, lon.Float64
	return &a, &b
}

// storedASNValue returns the enriched number and organization when outcome is value.
// A null number, a negative number, or a number above uint32 max returns nil and an empty name.
func storedASNValue(outcome string, n sql.NullInt64, name sql.NullString) (*uint32, string) {
	if outcome != "value" || !n.Valid || n.Int64 < 0 || n.Int64 > math.MaxUint32 {
		return nil, ""
	}
	v := uint32(n.Int64)
	if name.Valid {
		return &v, name.String
	}
	return &v, ""
}

func nullInt(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}
