package dnshist

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

const (
	etherIPv4    = 0x0800
	etherIPv6    = 0x86dd
	etherVLAN    = 0x8100
	etherQinQ    = 0x88a8
	ipUDP        = 17
	ipTCP        = 6
	dnsPort      = 53
	maxTCPFlows  = 4096
	maxTCPBuffer = 128 * 1024
)

// Decoder turns captured network-layer packets into DNS events.
// TCP streams are reassembled per interface and 5-tuple.
type Decoder struct {
	tcp map[string]*tcpBuf
}

type tcpBuf struct {
	buf     []byte
	at      time.Time
	hasSeq  bool
	nextSeq uint32
}

// NewDecoder returns a decoder with an empty TCP hold table.
func NewDecoder() *Decoder {
	return &Decoder{tcp: map[string]*tcpBuf{}}
}

// Decode reads one network-layer packet. etherType is 0x0800 or 0x86dd.
// Packets that are not UDP/53 or TCP/53 return no events.
// A DNS payload that does not parse is returned as a failure event.
func (d *Decoder) Decode(now time.Time, iface string, etherType uint16, pkt []byte) []Event {
	src, dst, proto, payload, ipver, ok := splitIP(etherType, pkt)
	if !ok {
		return nil
	}
	switch proto {
	case ipUDP:
		return d.decodeUDP(now, iface, ipver, src, dst, payload)
	case ipTCP:
		return d.decodeTCP(now, iface, ipver, src, dst, payload)
	default:
		return nil
	}
}

func (d *Decoder) decodeUDP(now time.Time, iface string, ipver int, src, dst netip.Addr, payload []byte) []Event {
	if len(payload) < 8 {
		return nil
	}
	sport := binary.BigEndian.Uint16(payload[0:2])
	dport := binary.BigEndian.Uint16(payload[2:4])
	if sport != dnsPort && dport != dnsPort {
		return nil
	}
	udpLen := int(binary.BigEndian.Uint16(payload[4:6]))
	if udpLen < 8 || udpLen > len(payload) {
		return nil
	}
	dns := payload[8:udpLen]
	ev := Event{Time: now, Iface: iface, IPVer: ipver, Proto: "udp", Src: src, SrcPort: sport, Dst: dst, DstPort: dport, Raw: append([]byte(nil), dns...)}
	msg, err := Parse(dns)
	if err != nil {
		ev.Failure = err.Error()
		return []Event{ev}
	}
	ev.Message = &msg
	return []Event{ev}
}

func (d *Decoder) decodeTCP(now time.Time, iface string, ipver int, src, dst netip.Addr, payload []byte) []Event {
	if len(payload) < 20 {
		return nil
	}
	sport := binary.BigEndian.Uint16(payload[0:2])
	dport := binary.BigEndian.Uint16(payload[2:4])
	if sport != dnsPort && dport != dnsPort {
		return nil
	}
	off := int(payload[12]>>4) * 4
	if off < 20 || off > len(payload) {
		return []Event{{Time: now, Iface: iface, IPVer: ipver, Proto: "tcp", Src: src, SrcPort: sport, Dst: dst, DstPort: dport, Failure: "short tcp header", Raw: append([]byte(nil), payload...)}}
	}
	seq := binary.BigEndian.Uint32(payload[4:8])
	flags := payload[13]
	const (
		tcpFIN = 0x01
		tcpSYN = 0x02
		tcpRST = 0x04
	)
	key := fmt.Sprintf("%s|%s|%d|%s|%d", iface, src, sport, dst, dport)
	if flags&(tcpSYN|tcpRST) != 0 {
		delete(d.tcp, key)
	}
	data := payload[off:]
	if len(data) == 0 {
		if flags&(tcpFIN|tcpRST) != 0 {
			delete(d.tcp, key)
		}
		return nil
	}
	hold := d.tcp[key]
	if hold == nil {
		if len(d.tcp) >= maxTCPFlows {
			d.expireTCP(now)
			if len(d.tcp) >= maxTCPFlows {
				return nil
			}
		}
		hold = &tcpBuf{}
		d.tcp[key] = hold
	}
	if hold.hasSeq {
		// Ignore exact or fully overlapped retransmissions (signed 32-bit diff).
		diff := int32(seq - hold.nextSeq)
		if diff < 0 {
			overlap := int(-diff)
			if overlap >= len(data) {
				return nil
			}
			data = data[overlap:]
			seq = hold.nextSeq
		}
	}
	if len(hold.buf)+len(data) > maxTCPBuffer {
		delete(d.tcp, key)
		return nil
	}
	hold.buf = append(hold.buf, data...)
	hold.nextSeq = seq + uint32(len(data))
	hold.hasSeq = true
	hold.at = now
	var out []Event
	for {
		if len(hold.buf) < 2 {
			break
		}
		n := int(binary.BigEndian.Uint16(hold.buf[:2]))
		if n == 0 {
			copy(hold.buf, hold.buf[2:])
			hold.buf = hold.buf[:len(hold.buf)-2]
			continue
		}
		if len(hold.buf) < 2+n {
			break
		}
		dns := append([]byte(nil), hold.buf[2:2+n]...)
		rem := len(hold.buf) - (2 + n)
		copy(hold.buf, hold.buf[2+n:])
		hold.buf = hold.buf[:rem]
		ev := Event{Time: now, Iface: iface, IPVer: ipver, Proto: "tcp", Src: src, SrcPort: sport, Dst: dst, DstPort: dport, Raw: dns}
		msg, err := Parse(dns)
		if err != nil {
			ev.Failure = err.Error()
		} else {
			ev.Message = &msg
		}
		out = append(out, ev)
	}
	if len(hold.buf) == 0 && flags&tcpFIN != 0 {
		delete(d.tcp, key)
	} else if len(hold.buf) == 0 {
		hold.buf = nil
	}
	d.expireTCP(now)
	return out
}

func (d *Decoder) expireTCP(now time.Time) {
	for k, hold := range d.tcp {
		if now.Sub(hold.at) > 30*time.Second {
			delete(d.tcp, k)
		}
	}
}

func splitIP(etherType uint16, pkt []byte) (src, dst netip.Addr, proto uint8, payload []byte, ipver int, ok bool) {
	for etherType == etherVLAN || etherType == etherQinQ {
		if len(pkt) < 4 {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		etherType = binary.BigEndian.Uint16(pkt[2:4])
		pkt = pkt[4:]
	}
	switch etherType {
	case etherIPv4:
		if len(pkt) < 20 {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || ihl > len(pkt) {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		frag := binary.BigEndian.Uint16(pkt[6:8])
		if frag&0x3fff != 0 {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if total < ihl || total > len(pkt) {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		return src, dst, pkt[9], pkt[ihl:total], 4, true
	case etherIPv6:
		if len(pkt) < 40 {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))
		next := pkt[6]
		off := 40
		plen := int(binary.BigEndian.Uint16(pkt[4:6]))
		end := 40 + plen
		if end > len(pkt) {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		for next == 0 || next == 43 || next == 60 {
			if off+2 > end {
				return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
			}
			nh := pkt[off]
			hlen := (int(pkt[off+1]) + 1) * 8
			if off+hlen > end {
				return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
			}
			next = nh
			off += hlen
		}
		if next == 44 {
			return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
		}
		return src, dst, next, pkt[off:end], 6, true
	default:
		return netip.Addr{}, netip.Addr{}, 0, nil, 0, false
	}
}
