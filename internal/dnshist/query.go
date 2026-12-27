package dnshist

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ErrBadFilter means a DNS list cursor cannot be applied.
var ErrBadFilter = errors.New("dnshist: bad filter")

// Query reads DNS history through the statements prepared at Open.
// It does not write rows.
type Query struct {
	db *DB
}

// NewQuery returns a reader over db. A nil db, or a db whose statements
// were not prepared, returns an error.
func NewQuery(db *DB) (*Query, error) {
	if db == nil || db.pool == nil || db.stmts == nil {
		return nil, fmt.Errorf("dnshist: nil db")
	}
	return &Query{db: db}, nil
}

// Range is the half-open window [Start, End).
type Range struct {
	Start            time.Time
	End              time.Time
	TZ               string
	Day              string
	BoundaryAdjusted bool
}

// Session is one capture run.
type Session struct {
	ID              int64   `json:"id"`
	StartedAt       string  `json:"started_at"`
	EndedAt         *string `json:"ended_at"`
	Filter          string  `json:"filter"`
	PacketsCaptured int64   `json:"packets_captured"`
	PacketsDropped  int64   `json:"packets_dropped"`
	ParseFailures   int64   `json:"parse_failures"`
}

// MessageRow is one history row for the message list.
type MessageRow struct {
	ID             int64   `json:"id"`
	TS             string  `json:"ts"`
	Iface          string  `json:"iface"`
	Proto          string  `json:"proto"`
	Src            string  `json:"src"`
	Sport          int     `json:"sport"`
	Dst            string  `json:"dst"`
	Dport          int     `json:"dport"`
	DNSID          int     `json:"dns_id"`
	QR             string  `json:"qr"`
	RCode          *string `json:"rcode"`
	QName          string  `json:"qname"`
	QType          string  `json:"qtype"`
	QueryMessageID *int64  `json:"query_message_id"`
}

// MessageFilter selects rows for Messages.
type MessageFilter struct {
	Range
	Name   string
	QType  *uint16
	QR     string
	RCode  *uint8
	Iface  string
	Proto  string
	Src    string
	Dst    string
	DNSID  *uint16
	Paired *bool
	Limit  int
	Cursor string
}

// MessagePage is one keyset page of DNS messages.
// NextCursor is the plaintext keyset for the next page, or empty when
// there is no next page. The API encrypts that string before it leaves
// the daemon.
type MessagePage struct {
	Messages   []MessageRow
	NextCursor string
}

// MessageDetail is one message with questions and records.
type MessageDetail struct {
	ID             int64           `json:"id"`
	TS             string          `json:"ts"`
	Iface          string          `json:"iface"`
	Proto          string          `json:"proto"`
	Src            string          `json:"src"`
	Sport          int             `json:"sport"`
	Dst            string          `json:"dst"`
	Dport          int             `json:"dport"`
	DNSID          int             `json:"dns_id"`
	QR             string          `json:"qr"`
	Opcode         int             `json:"opcode"`
	RCode          *string         `json:"rcode"`
	Flags          map[string]bool `json:"flags"`
	QueryMessageID *int64          `json:"query_message_id"`
	Questions      []QuestionJSON  `json:"questions"`
	Answers        []RecordJSON    `json:"answers"`
	Authority      []RecordJSON    `json:"authority"`
	Additional     []RecordJSON    `json:"additional"`
	Payload        string          `json:"payload,omitempty"`
}

// QuestionJSON is one question in a detail response.
type QuestionJSON struct {
	Name   string `json:"name"`
	QType  string `json:"qtype"`
	QClass int    `json:"qclass"`
}

// RecordJSON is one record in a detail response.
type RecordJSON struct {
	Name  string `json:"name"`
	RType string `json:"rtype"`
	TTL   int    `json:"ttl"`
	RData string `json:"rdata"`
}

// NameCount is one ranked name.
type NameCount struct {
	Name     string `json:"name"`
	QType    string `json:"qtype"`
	Queries  int64  `json:"queries"`
	NXDomain int64  `json:"nxdomain"`
	LastSeen string `json:"last_seen"`
}

// NameEvent is one query or response for a name.
type NameEvent struct {
	TS             string   `json:"ts"`
	Iface          string   `json:"iface"`
	QR             string   `json:"qr"`
	QType          string   `json:"qtype,omitempty"`
	RCode          *string  `json:"rcode,omitempty"`
	Src            string   `json:"src"`
	Answers        []string `json:"answers,omitempty"`
	MessageID      int64    `json:"message_id"`
	QueryMessageID *int64   `json:"query_message_id"`
}

// ClientCount is one query source.
type ClientCount struct {
	Addr     string `json:"addr"`
	Queries  int64  `json:"queries"`
	LastSeen string `json:"last_seen"`
}

// FailureRow is one undecodable port-53 packet.
type FailureRow struct {
	ID     int64  `json:"id"`
	TS     string `json:"ts"`
	Iface  string `json:"iface"`
	Reason string `json:"reason"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
}

// AddrRow is one A or AAAA record inside a CIDR.
type AddrRow struct {
	ID             int64   `json:"id"`
	TS             string  `json:"ts"`
	Iface          string  `json:"iface"`
	MessageID      int64   `json:"message_id"`
	QueryMessageID *int64  `json:"query_message_id"`
	QName          string  `json:"qname"`
	Name           string  `json:"name"`
	RType          string  `json:"rtype"`
	TTL            int     `json:"ttl"`
	Addr           string  `json:"addr"`
	RCode          *string `json:"rcode"`
}

// AddrFilter selects dns_addr rows.
type AddrFilter struct {
	Range
	Prefix  netip.Prefix
	QType   *uint16
	Section string
	Name    string
	Iface   string
	Limit   int
	Cursor  string
}

// AddrPage is one keyset page of A or AAAA records.
// NextCursor is the plaintext keyset for the next page, or empty when
// there is no next page.
type AddrPage struct {
	Addrs      []AddrRow
	NextCursor string
}

// FailurePage is one keyset page of parse failures.
// NextCursor is the plaintext keyset for the next page, or empty when
// there is no next page.
type FailurePage struct {
	Failures   []FailureRow
	NextCursor string
}

// Sessions lists capture runs, newest first.
func (q *Query) Sessions(ctx context.Context, limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listSessions, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var s Session
		var ended sql.NullString
		if err := rows.Scan(&s.ID, &s.StartedAt, &ended, &s.Filter, &s.PacketsCaptured, &s.PacketsDropped, &s.ParseFailures); err != nil {
			return nil, err
		}
		if ended.Valid {
			s.EndedAt = &ended.String
		}
		out = append(out, s)
	}
	if out == nil {
		out = []Session{}
	}
	return out, rows.Err()
}

// Messages lists DNS messages in the range, newest first.
// Cursor is the plaintext keyset from a previous NextCursor.
// A cursor that is not two decimal integers returns ErrBadFilter.
// The page holds at most Limit rows. NextCursor is set when another
// matching row exists after that page.
func (q *Query) Messages(ctx context.Context, f MessageFilter) (MessagePage, error) {
	page := MessagePage{Messages: []MessageRow{}}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	cursorSet, cursorID, err := parseDNSCursor(f.Cursor)
	if err != nil {
		return page, err
	}
	qr := -1
	switch f.QR {
	case "query":
		qr = 0
	case "response":
		qr = 1
	}
	rcode := -1
	if f.RCode != nil {
		rcode = int(*f.RCode)
	}
	dnsID := -1
	if f.DNSID != nil {
		dnsID = int(*f.DNSID)
	}
	paired := -1
	if f.Paired != nil {
		if *f.Paired {
			paired = 1
		} else {
			paired = 0
		}
	}
	name := f.Name
	suffix := 0
	like := ""
	exact := ""
	if name != "" {
		if strings.HasPrefix(name, ".") {
			suffix = 1
			like = "%" + name
		} else {
			exact = CanonicalName(name)
		}
	}
	qtype := -1
	if f.QType != nil {
		qtype = int(*f.QType)
	}
	start := f.Start.UTC().Format(time.RFC3339Nano)
	end := f.End.UTC().Format(time.RFC3339Nano)
	var rows *gatedRows
	switch {
	case f.Src != "":
		rows, err = q.db.stmtQuery(ctx, q.db.stmts.listMessagesSrc,
			f.Src, start, end,
			cursorSet, cursorID,
			f.Iface, f.Iface,
			f.Proto, f.Proto,
			f.Dst, f.Dst,
			dnsID, dnsID,
			qr, qr,
			rcode, rcode,
			paired, paired, paired,
			name, suffix, like, like, suffix, exact, exact,
			qtype, qtype,
			f.Limit+1,
		)
	case f.Dst != "":
		rows, err = q.db.stmtQuery(ctx, q.db.stmts.listMessagesDst,
			f.Dst, start, end,
			cursorSet, cursorID,
			f.Iface, f.Iface,
			f.Proto, f.Proto,
			f.Src, f.Src,
			dnsID, dnsID,
			qr, qr,
			rcode, rcode,
			paired, paired, paired,
			name, suffix, like, like, suffix, exact, exact,
			qtype, qtype,
			f.Limit+1,
		)
	default:
		rows, err = q.db.stmtQuery(ctx, q.db.stmts.listMessages,
			start, end,
			cursorSet, cursorID,
			f.Iface, f.Iface,
			f.Proto, f.Proto,
			f.Src, f.Src,
			f.Dst, f.Dst,
			dnsID, dnsID,
			qr, qr,
			rcode, rcode,
			paired, paired, paired,
			name, suffix, like, like, suffix, exact, exact,
			qtype, qtype,
			f.Limit+1,
		)
	}
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var prevMS, prevID int64
	for rows.Next() {
		var row MessageRow
		var qr int
		var rcode sql.NullInt64
		var qid sql.NullInt64
		var qtype sql.NullInt64
		if err := rows.Scan(&row.ID, &row.TS, &row.Iface, &row.Proto, &row.Src, &row.Sport, &row.Dst, &row.Dport, &row.DNSID, &qr, &rcode, &qid, &row.QName, &qtype); err != nil {
			return page, err
		}
		row.QType = typeNameNull(qtype)
		if qr == 1 {
			row.QR = "response"
		} else {
			row.QR = "query"
		}
		if rcode.Valid {
			name := RCodeName(uint8(rcode.Int64))
			row.RCode = &name
		}
		if qid.Valid {
			row.QueryMessageID = &qid.Int64
		}
		if len(page.Messages) == f.Limit {
			page.NextCursor = encodeDNSCursor(prevMS, prevID)
			break
		}
		page.Messages = append(page.Messages, row)
		prevMS, prevID = cursorMillis(row.TS), row.ID
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	return page, nil
}

// Message returns one message. ok is false when id is absent.
func (q *Query) Message(ctx context.Context, id int64, raw bool) (MessageDetail, bool, error) {
	var d MessageDetail
	var qr int
	var rcode sql.NullInt64
	var qid sql.NullInt64
	var aa, tc, rd, ra, ad, cd int
	var payload []byte
	err := q.db.stmtQueryRow(ctx, q.db.stmts.getMessage, id).
		Scan(&d.ID, &d.TS, &d.Iface, &d.Proto, &d.Src, &d.Sport, &d.Dst, &d.Dport, &d.DNSID, &qr, &d.Opcode, &rcode, &aa, &tc, &rd, &ra, &ad, &cd, &qid, &payload)
	if err == sql.ErrNoRows {
		return MessageDetail{}, false, nil
	}
	if err != nil {
		return MessageDetail{}, false, err
	}
	if qr == 1 {
		d.QR = "response"
	} else {
		d.QR = "query"
	}
	if rcode.Valid {
		name := RCodeName(uint8(rcode.Int64))
		d.RCode = &name
	}
	if qid.Valid {
		d.QueryMessageID = &qid.Int64
	}
	d.Flags = map[string]bool{"aa": aa == 1, "tc": tc == 1, "rd": rd == 1, "ra": ra == 1, "ad": ad == 1, "cd": cd == 1}
	d.Questions, err = q.questions(ctx, id)
	if err != nil {
		return MessageDetail{}, false, err
	}
	d.Answers, err = q.records(ctx, id, "answer")
	if err != nil {
		return MessageDetail{}, false, err
	}
	d.Authority, err = q.records(ctx, id, "authority")
	if err != nil {
		return MessageDetail{}, false, err
	}
	d.Additional, err = q.records(ctx, id, "additional")
	if err != nil {
		return MessageDetail{}, false, err
	}
	if raw && len(payload) > 0 {
		d.Payload = base64.StdEncoding.EncodeToString(payload)
	}
	return d, true, nil
}

func (q *Query) questions(ctx context.Context, id int64) ([]QuestionJSON, error) {
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listQuestions, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []QuestionJSON{}
	for rows.Next() {
		var qn QuestionJSON
		var qtype int
		if err := rows.Scan(&qn.Name, &qtype, &qn.QClass); err != nil {
			return nil, err
		}
		qn.QType = TypeName(uint16(qtype))
		out = append(out, qn)
	}
	return out, rows.Err()
}

func (q *Query) records(ctx context.Context, id int64, section string) ([]RecordJSON, error) {
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listRecords, id, section)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecordJSON{}
	for rows.Next() {
		var rec RecordJSON
		var rtype int
		if err := rows.Scan(&rec.Name, &rtype, &rec.TTL, &rec.RData); err != nil {
			return nil, err
		}
		rec.RType = TypeName(uint16(rtype))
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Names ranks question names by query count in the range.
func (q *Query) Names(ctx context.Context, r Range, qtype *uint16, iface string, limit int) ([]NameCount, error) {
	if limit <= 0 {
		limit = 100
	}
	qt := -1
	if qtype != nil {
		qt = int(*qtype)
	}
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listNames,
		r.Start.UTC().Format(time.RFC3339Nano), r.End.UTC().Format(time.RFC3339Nano),
		iface, iface, qt, qt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NameCount{}
	for rows.Next() {
		var n NameCount
		var qtype int
		if err := rows.Scan(&n.Name, &qtype, &n.Queries, &n.NXDomain, &n.LastSeen); err != nil {
			return nil, err
		}
		n.QType = TypeName(uint16(qtype))
		out = append(out, n)
	}
	return out, rows.Err()
}

// NameHistory returns query and response events for one name.
func (q *Query) NameHistory(ctx context.Context, r Range, name string, limit int) ([]NameEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	name = CanonicalName(name)
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.nameHistory,
		r.Start.UTC().Format(time.RFC3339Nano), r.End.UTC().Format(time.RFC3339Nano), name, name, limit)
	if err != nil {
		return nil, err
	}
	out := []NameEvent{}
	for rows.Next() {
		var ev NameEvent
		var qr int
		var rcode sql.NullInt64
		var qid sql.NullInt64
		var qtype sql.NullInt64
		if err := rows.Scan(&ev.MessageID, &ev.TS, &ev.Iface, &qr, &rcode, &ev.Src, &qid, &qtype); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ev.QType = typeNameNull(qtype)
		if qr == 1 {
			ev.QR = "response"
			if rcode.Valid {
				name := RCodeName(uint8(rcode.Int64))
				ev.RCode = &name
			}
		} else {
			ev.QR = "query"
		}
		if qid.Valid {
			ev.QueryMessageID = &qid.Int64
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	// Load answers after the history cursor closes so Vacuum can take the pool
	// between the two queries. A nested share while the cursor is open would
	// deadlock if Vacuum started waiting.
	for i := range out {
		if out[i].QR != "response" {
			continue
		}
		ans, err := q.records(ctx, out[i].MessageID, "answer")
		if err != nil {
			return nil, err
		}
		for _, a := range ans {
			out[i].Answers = append(out[i].Answers, fmt.Sprintf("%s %s ttl %d", a.RType, a.RData, a.TTL))
		}
	}
	return out, nil
}

// Clients ranks query source addresses in the range.
func (q *Query) Clients(ctx context.Context, r Range, iface string, limit int) ([]ClientCount, error) {
	if limit <= 0 {
		limit = 100
	}
	start := r.Start.UTC().Format(time.RFC3339Nano)
	end := r.End.UTC().Format(time.RFC3339Nano)
	var rows *gatedRows
	var err error
	if iface != "" {
		rows, err = q.db.stmtQuery(ctx, q.db.stmts.listClientsIface, iface, start, end, limit)
	} else {
		rows, err = q.db.stmtQuery(ctx, q.db.stmts.listClients, start, end, iface, iface, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClientCount{}
	for rows.Next() {
		var c ClientCount
		if err := rows.Scan(&c.Addr, &c.Queries, &c.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Failures lists parse failures in the range, newest first.
// cursor is the plaintext keyset from a previous NextCursor.
// A cursor that is not two decimal integers returns ErrBadFilter.
func (q *Query) Failures(ctx context.Context, r Range, iface string, limit int, cursor string) (FailurePage, error) {
	page := FailurePage{Failures: []FailureRow{}}
	if limit <= 0 {
		limit = 100
	}
	cursorSet, cursorID, err := parseDNSCursor(cursor)
	if err != nil {
		return page, err
	}
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listFailures,
		r.Start.UTC().Format(time.RFC3339Nano), r.End.UTC().Format(time.RFC3339Nano),
		cursorSet, cursorID, iface, iface, limit+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var prevMS, prevID int64
	for rows.Next() {
		var f FailureRow
		if err := rows.Scan(&f.ID, &f.TS, &f.Iface, &f.Reason, &f.Src, &f.Dst); err != nil {
			return page, err
		}
		if len(page.Failures) == limit {
			page.NextCursor = encodeDNSCursor(prevMS, prevID)
			break
		}
		page.Failures = append(page.Failures, f)
		prevMS, prevID = cursorMillis(f.TS), f.ID
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	return page, nil
}

// Addrs lists A or AAAA records whose address is inside f.Prefix, newest first.
// Cursor is the plaintext keyset from a previous NextCursor.
// A cursor that is not two decimal integers returns ErrBadFilter.
func (q *Query) Addrs(ctx context.Context, f AddrFilter) (AddrPage, error) {
	page := AddrPage{Addrs: []AddrRow{}}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if !f.Prefix.IsValid() {
		return page, fmt.Errorf("dnshist: invalid prefix")
	}
	cursorSet, cursorID, err := parseDNSCursor(f.Cursor)
	if err != nil {
		return page, err
	}
	prefix := f.Prefix.Masked()
	family := 6
	if prefix.Addr().Is4() {
		family = 4
	}
	first, last := prefixBounds(prefix)
	section := f.Section
	name := ""
	if f.Name != "" {
		name = CanonicalName(f.Name)
	}
	qtype := -1
	if f.QType != nil {
		qtype = int(*f.QType)
	}
	rows, err := q.db.stmtQuery(ctx, q.db.stmts.listAddrs,
		f.Start.UTC().Format(time.RFC3339Nano), f.End.UTC().Format(time.RFC3339Nano),
		family, first, last,
		cursorSet, cursorID,
		section, section, section,
		name, name,
		f.Iface, f.Iface,
		qtype, qtype,
		f.Limit+1,
	)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var prevMS, prevID int64
	for rows.Next() {
		var row AddrRow
		var qid sql.NullInt64
		var rtype int
		var rcode sql.NullInt64
		if err := rows.Scan(&row.ID, &row.TS, &row.Iface, &row.MessageID, &qid, &row.QName, &row.Name, &rtype, &row.TTL, &row.Addr, &rcode); err != nil {
			return page, err
		}
		row.RType = TypeName(uint16(rtype))
		if qid.Valid {
			row.QueryMessageID = &qid.Int64
		}
		if rcode.Valid {
			name := RCodeName(uint8(rcode.Int64))
			row.RCode = &name
		}
		if len(page.Addrs) == f.Limit {
			page.NextCursor = encodeDNSCursor(prevMS, prevID)
			break
		}
		page.Addrs = append(page.Addrs, row)
		prevMS, prevID = cursorMillis(row.TS), row.ID
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	return page, nil
}

// parseDNSCursor decodes the plaintext keyset "{ts_ms},{id}".
// An empty cursor is unset. The two integers are bound; they are not
// interpolated into SQL.
func parseDNSCursor(s string) (set int, id int64, err error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, ",")
	if !ok {
		return 0, 0, ErrBadFilter
	}
	ms, err := strconv.ParseInt(a, 10, 64)
	if err != nil || strconv.FormatInt(ms, 10) != a {
		return 0, 0, ErrBadFilter
	}
	id, err = strconv.ParseInt(b, 10, 64)
	if err != nil || strconv.FormatInt(id, 10) != b || id < 1 {
		return 0, 0, ErrBadFilter
	}
	return 1, id, nil
}

func encodeDNSCursor(ms, id int64) string {
	return fmt.Sprintf("%d,%d", ms, id)
}

func cursorMillis(ts string) int64 {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t, err = time.Parse(time.RFC3339, ts)
	}
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func prefixBounds(p netip.Prefix) (first, last []byte) {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		a := addr.As4()
		start := a
		end := a
		for i := bits; i < 32; i++ {
			byteI := i / 8
			bit := 7 - (i % 8)
			start[byteI] &^= 1 << bit
			end[byteI] |= 1 << bit
		}
		return start[:], end[:]
	}
	a := addr.As16()
	start := a
	end := a
	for i := bits; i < 128; i++ {
		byteI := i / 8
		bit := 7 - (i % 8)
		start[byteI] &^= 1 << bit
		end[byteI] |= 1 << bit
	}
	return start[:], end[:]
}

// typeNameNull is the mnemonic for a stored DNS type.
// A missing type is the empty string.
func typeNameNull(n sql.NullInt64) string {
	if !n.Valid {
		return ""
	}
	return TypeName(uint16(n.Int64))
}
