// Package dnshist captures DNS on port 53, stores each query and response
// in a SQLite file separate from the flow database, and answers history queries.
package dnshist

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ErrBadDNS means the payload is not a DNS message this parser can read.
var ErrBadDNS = errors.New("dnshist: bad dns")

// Question is one DNS question.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Record is one resource record. Addr is set for A and AAAA.
type Record struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData string
	Addr  netip.Addr
}

// Message is one decoded DNS query or response.
type Message struct {
	ID         uint16
	Response   bool
	Opcode     uint8
	RCode      uint8
	AA         bool
	TC         bool
	RD         bool
	RA         bool
	AD         bool
	CD         bool
	Questions  []Question
	Answers    []Record
	Authority  []Record
	Additional []Record
	EDNSUDP    *uint16
	DNSSECOK   *bool
	Payload    []byte
}

// Parse reads one DNS message. payload is the DNS bytes after UDP or the
// TCP length prefix. The result keeps a copy of payload.
// A truncated header, a bad name, or a record that runs past the end
// returns ErrBadDNS.
func Parse(payload []byte) (Message, error) {
	if len(payload) < 12 {
		return Message{}, fmt.Errorf("%w: short header", ErrBadDNS)
	}
	flags := binary.BigEndian.Uint16(payload[2:4])
	msg := Message{
		ID:       binary.BigEndian.Uint16(payload[0:2]),
		Response: flags&0x8000 != 0,
		Opcode:   uint8((flags >> 11) & 0xf),
		AA:       flags&0x0400 != 0,
		TC:       flags&0x0200 != 0,
		RD:       flags&0x0100 != 0,
		RA:       flags&0x0080 != 0,
		AD:       flags&0x0020 != 0,
		CD:       flags&0x0010 != 0,
		RCode:    uint8(flags & 0xf),
		Payload:  append([]byte(nil), payload...),
	}
	qd := int(binary.BigEndian.Uint16(payload[4:6]))
	an := int(binary.BigEndian.Uint16(payload[6:8]))
	ns := int(binary.BigEndian.Uint16(payload[8:10]))
	ar := int(binary.BigEndian.Uint16(payload[10:12]))
	off := 12
	var err error
	msg.Questions, off, err = parseQuestions(payload, off, qd)
	if err != nil {
		return Message{}, err
	}
	msg.Answers, off, err = parseRecords(payload, off, an, &msg)
	if err != nil {
		return Message{}, err
	}
	msg.Authority, off, err = parseRecords(payload, off, ns, &msg)
	if err != nil {
		return Message{}, err
	}
	msg.Additional, _, err = parseRecords(payload, off, ar, &msg)
	if err != nil {
		return Message{}, err
	}
	return msg, nil
}

func parseQuestions(payload []byte, off, n int) ([]Question, int, error) {
	capHint := n
	if max := (len(payload) - off) / 5; max < capHint {
		if max < 0 {
			max = 0
		}
		capHint = max
	}
	out := make([]Question, 0, capHint)
	for i := 0; i < n; i++ {
		name, next, err := parseName(payload, off)
		if err != nil {
			return nil, 0, err
		}
		if next+4 > len(payload) {
			return nil, 0, fmt.Errorf("%w: short question", ErrBadDNS)
		}
		out = append(out, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(payload[next : next+2]),
			Class: binary.BigEndian.Uint16(payload[next+2 : next+4]),
		})
		off = next + 4
	}
	return out, off, nil
}

func parseRecords(payload []byte, off, n int, msg *Message) ([]Record, int, error) {
	capHint := n
	if max := (len(payload) - off) / 11; max < capHint {
		if max < 0 {
			max = 0
		}
		capHint = max
	}
	out := make([]Record, 0, capHint)
	for i := 0; i < n; i++ {
		name, next, err := parseName(payload, off)
		if err != nil {
			return nil, 0, err
		}
		if next+10 > len(payload) {
			return nil, 0, fmt.Errorf("%w: short record", ErrBadDNS)
		}
		typ := binary.BigEndian.Uint16(payload[next : next+2])
		class := binary.BigEndian.Uint16(payload[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(payload[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(payload[next+8 : next+10]))
		start := next + 10
		end := start + rdlen
		if end > len(payload) {
			return nil, 0, fmt.Errorf("%w: short rdata", ErrBadDNS)
		}
		rec := Record{Name: name, Type: typ, Class: class, TTL: ttl}
		if typ == 41 {
			udp := class
			msg.EDNSUDP = &udp
			do := ttl&0x8000 != 0
			msg.DNSSECOK = &do
			rec.RData = hex.EncodeToString(payload[start:end])
		} else {
			text, addr, err := formatRData(payload, start, end, typ)
			if err != nil {
				return nil, 0, err
			}
			rec.RData = text
			rec.Addr = addr
		}
		out = append(out, rec)
		off = end
	}
	return out, off, nil
}

func parseName(payload []byte, off int) (string, int, error) {
	if off < 0 || off >= len(payload) {
		return "", 0, fmt.Errorf("%w: short name", ErrBadDNS)
	}
	var labels []string
	jumped := false
	next := off
	hops := 0
	seen := 0
	for {
		if off >= len(payload) {
			return "", 0, fmt.Errorf("%w: short name", ErrBadDNS)
		}
		n := int(payload[off])
		if n == 0 {
			if !jumped {
				next = off + 1
			}
			break
		}
		if n&0xc0 == 0xc0 {
			if off+1 >= len(payload) {
				return "", 0, fmt.Errorf("%w: short pointer", ErrBadDNS)
			}
			ptr := int(binary.BigEndian.Uint16(payload[off:off+2]) & 0x3fff)
			if ptr < 12 || ptr >= len(payload) {
				return "", 0, fmt.Errorf("%w: bad pointer", ErrBadDNS)
			}
			if !jumped {
				next = off + 2
			}
			off = ptr
			jumped = true
			hops++
			if hops > 128 {
				return "", 0, fmt.Errorf("%w: pointer loop", ErrBadDNS)
			}
			continue
		}
		if n&0xc0 != 0 {
			return "", 0, fmt.Errorf("%w: bad label", ErrBadDNS)
		}
		off++
		if off+n > len(payload) {
			return "", 0, fmt.Errorf("%w: short label", ErrBadDNS)
		}
		labels = append(labels, strings.ToLower(string(payload[off:off+n])))
		off += n
		seen += n + 1
		if seen > 255 {
			return "", 0, fmt.Errorf("%w: long name", ErrBadDNS)
		}
		if !jumped {
			next = off
		}
	}
	if len(labels) == 0 {
		return ".", next, nil
	}
	return strings.Join(labels, ".") + ".", next, nil
}

func formatRData(payload []byte, start, end int, typ uint16) (string, netip.Addr, error) {
	raw := payload[start:end]
	switch typ {
	case 1:
		if len(raw) != 4 {
			return "", netip.Addr{}, fmt.Errorf("%w: A length", ErrBadDNS)
		}
		addr := netip.AddrFrom4([4]byte(raw))
		return addr.String(), addr, nil
	case 28:
		if len(raw) != 16 {
			return "", netip.Addr{}, fmt.Errorf("%w: AAAA length", ErrBadDNS)
		}
		addr := netip.AddrFrom16([16]byte(raw))
		return addr.String(), addr, nil
	case 2, 5, 12:
		if len(raw) == 0 {
			return "", netip.Addr{}, fmt.Errorf("%w: empty name rdata", ErrBadDNS)
		}
		name, next, err := parseName(payload[:end], start)
		if err != nil {
			return "", netip.Addr{}, err
		}
		if next != end {
			return "", netip.Addr{}, fmt.Errorf("%w: trailing name rdata", ErrBadDNS)
		}
		return name, netip.Addr{}, nil
	case 15:
		if len(raw) < 3 {
			return "", netip.Addr{}, fmt.Errorf("%w: MX length", ErrBadDNS)
		}
		name, next, err := parseName(payload[:end], start+2)
		if err != nil {
			return "", netip.Addr{}, err
		}
		if next != end {
			return "", netip.Addr{}, fmt.Errorf("%w: trailing MX rdata", ErrBadDNS)
		}
		return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(raw[:2]), name), netip.Addr{}, nil
	case 16:
		var parts []string
		i := 0
		for i < len(raw) {
			n := int(raw[i])
			i++
			if i+n > len(raw) {
				return "", netip.Addr{}, fmt.Errorf("%w: TXT length", ErrBadDNS)
			}
			parts = append(parts, string(raw[i:i+n]))
			i += n
		}
		return strings.Join(parts, " "), netip.Addr{}, nil
	case 43:
		if len(raw) < 5 {
			return "", netip.Addr{}, fmt.Errorf("%w: DS length", ErrBadDNS)
		}
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(raw[0:2]), raw[2], raw[3], hex.EncodeToString(raw[4:])), netip.Addr{}, nil
	case 48:
		if len(raw) < 5 {
			return "", netip.Addr{}, fmt.Errorf("%w: DNSKEY length", ErrBadDNS)
		}
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(raw[0:2]), raw[2], raw[3], base64.StdEncoding.EncodeToString(raw[4:])), netip.Addr{}, nil
	default:
		return hex.EncodeToString(raw), netip.Addr{}, nil
	}
}

// TypeName returns the mnemonic for a DNS type, or the decimal type.
func TypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 41:
		return "OPT"
	case 43:
		return "DS"
	case 46:
		return "RRSIG"
	case 47:
		return "NSEC"
	case 48:
		return "DNSKEY"
	case 50:
		return "NSEC3"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("%d", t)
	}
}

// ParseType accepts a mnemonic or a decimal type. ok is false when text is empty
// or not a known name and not a uint16.
func ParseType(text string) (uint16, bool) {
	if text == "" {
		return 0, false
	}
	switch strings.ToUpper(text) {
	case "A":
		return 1, true
	case "NS":
		return 2, true
	case "CNAME":
		return 5, true
	case "SOA":
		return 6, true
	case "PTR":
		return 12, true
	case "MX":
		return 15, true
	case "TXT":
		return 16, true
	case "AAAA":
		return 28, true
	case "SRV":
		return 33, true
	case "OPT":
		return 41, true
	case "DS":
		return 43, true
	case "RRSIG":
		return 46, true
	case "NSEC":
		return 47, true
	case "DNSKEY":
		return 48, true
	case "NSEC3":
		return 50, true
	case "HTTPS":
		return 65, true
	case "SVCB":
		return 64, true
	}
	v, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// RCodeName returns the mnemonic for a DNS rcode.
func RCodeName(c uint8) string {
	switch c {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("%d", c)
	}
}

// ParseRCode accepts a mnemonic or a decimal rcode.
func ParseRCode(text string) (uint8, bool) {
	if text == "" {
		return 0, false
	}
	switch strings.ToUpper(text) {
	case "NOERROR":
		return 0, true
	case "FORMERR":
		return 1, true
	case "SERVFAIL":
		return 2, true
	case "NXDOMAIN":
		return 3, true
	case "NOTIMP":
		return 4, true
	case "REFUSED":
		return 5, true
	}
	v, err := strconv.ParseUint(text, 10, 8)
	if err != nil {
		return 0, false
	}
	return uint8(v), true
}

// CanonicalName lowercases name and adds a trailing dot.
func CanonicalName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return ""
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}
