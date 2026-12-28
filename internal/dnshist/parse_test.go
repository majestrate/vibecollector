package dnshist

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func TestParseQueryAndResponse(t *testing.T) {
	q := encodeQuery(0x1234, "Example.COM", 1)
	msg, err := Parse(q)
	if err != nil {
		t.Fatal(err)
	}
	if msg.ID != 0x1234 || msg.Response || len(msg.Questions) != 1 || msg.Questions[0].Name != "example.com." || msg.Questions[0].Type != 1 {
		t.Fatalf("%+v", msg)
	}
	r := encodeResponse(0x1234, "example.com", 1, netip.MustParseAddr("192.0.2.10"))
	msg, err = Parse(r)
	if err != nil {
		t.Fatal(err)
	}
	if !msg.Response || len(msg.Answers) != 1 || msg.Answers[0].Addr != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("%+v", msg)
	}
}

func TestParseAAAA(t *testing.T) {
	r := encodeResponse(1, "example.com", 28, netip.MustParseAddr("2001:db8::10"))
	msg, err := Parse(r)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Answers[0].Addr != netip.MustParseAddr("2001:db8::10") {
		t.Fatal(msg.Answers[0])
	}
}

func TestParseShort(t *testing.T) {
	if _, err := Parse([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseDS(t *testing.T) {
	digest, err := hex.DecodeString("2bb183af5f22588179a53b0a98631fad1a292118")
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 4+len(digest))
	binary.BigEndian.PutUint16(raw[0:2], 60485)
	raw[2] = 5
	raw[3] = 1
	copy(raw[4:], digest)
	msg, err := Parse(encodeRDataResponse(1, "dskey.example.com", 43, raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 1 || msg.Answers[0].Type != 43 {
		t.Fatalf("%+v", msg.Answers)
	}
	want := "60485 5 1 2bb183af5f22588179a53b0a98631fad1a292118"
	if msg.Answers[0].RData != want {
		t.Fatalf("rdata %q", msg.Answers[0].RData)
	}
	if TypeName(43) != "DS" {
		t.Fatal(TypeName(43))
	}
	if n, ok := ParseType("DS"); !ok || n != 43 {
		t.Fatal(n, ok)
	}
}

func TestParseDNSKEY(t *testing.T) {
	key := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	raw := make([]byte, 4+len(key))
	binary.BigEndian.PutUint16(raw[0:2], 256)
	raw[2] = 3
	raw[3] = 5
	copy(raw[4:], key)
	msg, err := Parse(encodeRDataResponse(1, "example.com", 48, raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 1 || msg.Answers[0].Type != 48 {
		t.Fatalf("%+v", msg.Answers)
	}
	want := "256 3 5 " + base64.StdEncoding.EncodeToString(key)
	if msg.Answers[0].RData != want {
		t.Fatalf("rdata %q", msg.Answers[0].RData)
	}
	if TypeName(48) != "DNSKEY" {
		t.Fatal(TypeName(48))
	}
	if n, ok := ParseType("dnskey"); !ok || n != 48 {
		t.Fatal(n, ok)
	}
	if TypeName(46) != "RRSIG" || TypeName(47) != "NSEC" || TypeName(50) != "NSEC3" {
		t.Fatal(TypeName(46), TypeName(47), TypeName(50))
	}
	if n, ok := ParseType("RRSIG"); !ok || n != 46 {
		t.Fatal(n, ok)
	}
}

func TestParseDSAndDNSKEYShort(t *testing.T) {
	if _, err := Parse(encodeRDataResponse(1, "example.com", 43, []byte{1, 2, 3, 4})); err == nil {
		t.Fatal("short DS")
	}
	if _, err := Parse(encodeRDataResponse(1, "example.com", 48, []byte{1, 2, 3, 4})); err == nil {
		t.Fatal("short DNSKEY")
	}
}

func encodeQuery(id uint16, name string, qtype uint16) []byte {
	var b []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	b = append(b, hdr...)
	b = append(b, encodeName(name)...)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	return append(b, tail...)
}

func encodeResponse(id uint16, name string, qtype uint16, addr netip.Addr) []byte {
	b := encodeQuery(id, name, qtype)
	binary.BigEndian.PutUint16(b[2:4], 0x8180)
	binary.BigEndian.PutUint16(b[6:8], 1)
	b = append(b, 0xc0, 0x0c)
	rec := make([]byte, 10)
	binary.BigEndian.PutUint16(rec[0:2], qtype)
	binary.BigEndian.PutUint16(rec[2:4], 1)
	binary.BigEndian.PutUint32(rec[4:8], 300)
	raw := addr.AsSlice()
	binary.BigEndian.PutUint16(rec[8:10], uint16(len(raw)))
	b = append(b, rec...)
	return append(b, raw...)
}

func encodeRDataResponse(id uint16, name string, qtype uint16, raw []byte) []byte {
	b := encodeQuery(id, name, qtype)
	binary.BigEndian.PutUint16(b[2:4], 0x8180)
	binary.BigEndian.PutUint16(b[6:8], 1)
	b = append(b, 0xc0, 0x0c)
	rec := make([]byte, 10)
	binary.BigEndian.PutUint16(rec[0:2], qtype)
	binary.BigEndian.PutUint16(rec[2:4], 1)
	binary.BigEndian.PutUint32(rec[4:8], 300)
	binary.BigEndian.PutUint16(rec[8:10], uint16(len(raw)))
	b = append(b, rec...)
	return append(b, raw...)
}

func encodeName(name string) []byte {
	name = CanonicalName(name)
	var b []byte
	if name == "." {
		return []byte{0}
	}
	for _, lab := range splitName(name) {
		b = append(b, byte(len(lab)))
		b = append(b, lab...)
	}
	return append(b, 0)
}

func splitName(name string) []string {
	name = CanonicalName(name)
	if name == "." {
		return nil
	}
	name = name[:len(name)-1]
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

func TestDNSParserAndFrameRegressionFixes(t *testing.T) {
	// ParseType / ParseRCode overflow and OPT.
	if _, ok := ParseType("65536"); ok {
		t.Fatal("ParseType(65536) should fail")
	}
	if _, ok := ParseRCode("256"); ok {
		t.Fatal("ParseRCode(256) should fail")
	}
	if typ, ok := ParseType("OPT"); !ok || typ != 41 {
		t.Fatalf("ParseType(OPT) = %d, %v", typ, ok)
	}

	// Empty CNAME RDATA must fail instead of reading into subsequent bytes.
	badCNAME := encodeRDataResponse(7, "a.example", 5, nil)
	if _, err := Parse(badCNAME); err == nil {
		t.Fatal("expected error for empty CNAME rdata")
	}
	// Trailing garbage in CNAME RDATA must fail.
	trailingCNAME := encodeRDataResponse(7, "a.example", 5, []byte{0, 0xaa})
	if _, err := Parse(trailingCNAME); err == nil {
		t.Fatal("expected error for trailing CNAME rdata")
	}

	// IPv4 first fragment (MF=1, offset=0) must be dropped.
	dec := NewDecoder()
	q := encodeQuery(9, "frag.example", 1)
	pkt := ipv4UDP(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 50000, 53, q)
	pkt[6] = 0x20 // MF=1
	if evs := dec.Decode(time.Now().UTC(), "eth0", etherIPv4, pkt); len(evs) != 0 {
		t.Fatalf("expected IPv4 first fragment dropped, got %d events", len(evs))
	}

	// 802.1Q VLAN-tagged IPv4 UDP DNS frame must decode.
	pkt[6] = 0x00
	vlan := append([]byte{0x00, 0x0a, 0x08, 0x00}, pkt...)
	if evs := dec.Decode(time.Now().UTC(), "eth0", etherVLAN, vlan); len(evs) != 1 || evs[0].Message == nil {
		t.Fatalf("expected VLAN DNS frame to decode, got %+v", evs)
	}
}
