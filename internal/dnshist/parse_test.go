package dnshist

import (
	"encoding/binary"
	"net/netip"
	"testing"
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
