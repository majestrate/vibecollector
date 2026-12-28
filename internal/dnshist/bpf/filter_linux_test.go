//go:build linux

package bpf

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	etherVLAN = 0x8100
	etherQinQ = 0x88a8
	ipTCP     = 6
	ipUDP     = 17
)

func TestObjectParses(t *testing.T) {
	spec, err := loadDnsfilter()
	if err != nil {
		t.Fatal(err)
	}
	prog := spec.Programs["dns_filter"]
	if prog == nil {
		t.Fatal("program dns_filter missing")
	}
	if prog.Type != ebpf.SocketFilter {
		t.Fatalf("program type = %v, want %v", prog.Type, ebpf.SocketFilter)
	}
	if prog.License != "AGPL-3.0" {
		t.Fatalf("license = %q, want AGPL-3.0", prog.License)
	}
	if len(prog.Instructions) == 0 {
		t.Fatal("program has no instructions")
	}
}

func TestFilterGuardsAndErrorFormatting(t *testing.T) {
	var nilFilter *Filter
	if err := nilFilter.Attach(-1); err == nil {
		t.Fatal("nil Filter.Attach succeeded")
	}
	if err := nilFilter.Close(); err != nil {
		t.Fatalf("nil Filter.Close = %v", err)
	}
	if err := (&Filter{}).Attach(-1); err == nil {
		t.Fatal("unloaded Filter.Attach succeeded")
	}
	plain := loadError(errors.New("eperm"))
	if !strings.Contains(plain.Error(), "dnshist/bpf: load filter: eperm") {
		t.Fatalf("plain loadError = %q", plain)
	}
	ve := &ebpf.VerifierError{Cause: errors.New("verify failed"), Log: []string{"invalid mem access"}}
	wrapped := loadError(ve)
	if !strings.Contains(wrapped.Error(), "invalid mem access") {
		t.Fatalf("verifier loadError = %q", wrapped)
	}
}

func TestDNSFilterKernelLoadAndAttach(t *testing.T) {
	filter, err := Load()
	if err != nil {
		if errors.Is(err, unix.EPERM) && os.Geteuid() != 0 {
			t.Skipf("requires CAP_BPF or unprivileged_bpf_disabled=0: %v", err)
		}
		t.Fatalf("Load: %v", err)
	}
	defer filter.Close()

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer unix.Close(fd)
	if err := filter.Attach(fd); err != nil {
		t.Fatalf("Attach: %v", err)
	}
}

// evalEBPF executes the LLVM-compiled eBPF socket filter instructions from the
// embedded ELF object against a synthetic __sk_buff context (skb->protocol at
// offset 0x10 and packet bytes accessed through bpf_skb_load_bytes).
func evalEBPF(t *testing.T, insns asm.Instructions, etherType uint16, pkt []byte) uint32 {
	t.Helper()
	const (
		ctxBase       = uint64(0x10000000)
		stackBase     = uint64(0x20000000)
		stackSize     = 512
		skbProtoOff   = 0x10
		maxStepCount  = 10000
		fnSkbLoadByte = 26
	)
	var (
		regs  [11]uint64
		stack [stackSize]byte
	)
	regs[1] = ctxBase
	regs[10] = stackBase + stackSize

	readMem := func(addr uint64, size int) uint64 {
		if addr >= ctxBase && addr < ctxBase+256 {
			off := addr - ctxBase
			if off == skbProtoOff && size == 4 {
				// struct sk_buff.protocol is __be16 loaded in host byte order.
				var b [2]byte
				binary.BigEndian.PutUint16(b[:], etherType)
				return uint64(binary.NativeEndian.Uint16(b[:]))
			}
			t.Fatalf("unexpected ctx read at offset 0x%x size %d", off, size)
		}
		if addr >= stackBase && addr+uint64(size) <= stackBase+stackSize {
			off := int(addr - stackBase)
			switch size {
			case 1:
				return uint64(stack[off])
			case 2:
				return uint64(binary.NativeEndian.Uint16(stack[off : off+2]))
			case 4:
				return uint64(binary.NativeEndian.Uint32(stack[off : off+4]))
			case 8:
				return binary.NativeEndian.Uint64(stack[off : off+8])
			}
		}
		t.Fatalf("out-of-bounds read at 0x%x size %d", addr, size)
		return 0
	}

	writeMem := func(addr uint64, size int, val uint64) {
		if addr < stackBase || addr+uint64(size) > stackBase+stackSize {
			t.Fatalf("out-of-bounds write at 0x%x size %d", addr, size)
		}
		off := int(addr - stackBase)
		switch size {
		case 1:
			stack[off] = byte(val)
		case 2:
			binary.NativeEndian.PutUint16(stack[off:off+2], uint16(val))
		case 4:
			binary.NativeEndian.PutUint32(stack[off:off+4], uint32(val))
		case 8:
			binary.NativeEndian.PutUint64(stack[off:off+8], val)
		default:
			t.Fatalf("unsupported write size %d", size)
		}
	}

	for pc, steps := 0, 0; pc < len(insns); steps++ {
		if steps > maxStepCount {
			t.Fatal("eBPF evaluator exceeded step limit")
		}
		ins := insns[pc]
		cls := ins.OpCode.Class()
		switch cls {
		case asm.ALUClass, asm.ALU64Class:
			aluOp := ins.OpCode.ALUOp()
			if aluOp == asm.Swap {
				v := regs[ins.Dst]
				switch ins.Constant {
				case 16:
					if ins.OpCode.Endianness() == asm.BE {
						var b [2]byte
						binary.NativeEndian.PutUint16(b[:], uint16(v))
						regs[ins.Dst] = uint64(binary.BigEndian.Uint16(b[:]))
					} else {
						regs[ins.Dst] = uint64(bits.ReverseBytes16(uint16(v)))
					}
				case 32:
					var b [4]byte
					binary.NativeEndian.PutUint32(b[:], uint32(v))
					regs[ins.Dst] = uint64(binary.BigEndian.Uint32(b[:]))
				default:
					t.Fatalf("unsupported byte swap size %d at pc=%d", ins.Constant, pc)
				}
				pc++
				continue
			}
			var src uint64
			if ins.OpCode.Source() == asm.RegSource {
				src = regs[ins.Src]
			} else {
				src = uint64(int64(int32(ins.Constant)))
			}
			dst := regs[ins.Dst]
			is32 := cls == asm.ALUClass
			if is32 {
				dst = uint64(uint32(dst))
				src = uint64(uint32(src))
			}
			var out uint64
			switch aluOp {
			case asm.Mov:
				out = src
			case asm.Add:
				out = dst + src
			case asm.Sub:
				out = dst - src
			case asm.And:
				out = dst & src
			case asm.Or:
				out = dst | src
			case asm.Xor:
				out = dst ^ src
			case asm.LSh:
				if is32 {
					out = uint64(uint32(dst) << (src & 31))
				} else {
					out = dst << (src & 63)
				}
			case asm.RSh:
				if is32 {
					out = uint64(uint32(dst) >> (src & 31))
				} else {
					out = dst >> (src & 63)
				}
			default:
				t.Fatalf("unsupported ALU op %v at pc=%d (%v)", aluOp, pc, ins)
			}
			if is32 {
				regs[ins.Dst] = uint64(uint32(out))
			} else {
				regs[ins.Dst] = out
			}
			pc++

		case asm.LdXClass:
			addr := uint64(int64(regs[ins.Src]) + int64(ins.Offset))
			regs[ins.Dst] = readMem(addr, ins.OpCode.Size().Sizeof())
			pc++

		case asm.StXClass:
			addr := uint64(int64(regs[ins.Dst]) + int64(ins.Offset))
			writeMem(addr, ins.OpCode.Size().Sizeof(), regs[ins.Src])
			pc++

		case asm.StClass:
			addr := uint64(int64(regs[ins.Dst]) + int64(ins.Offset))
			writeMem(addr, ins.OpCode.Size().Sizeof(), uint64(ins.Constant))
			pc++

		case asm.JumpClass, asm.Jump32Class:
			jmpOp := ins.OpCode.JumpOp()
			switch jmpOp {
			case asm.Exit:
				return uint32(regs[0])
			case asm.Call:
				if ins.Constant != fnSkbLoadByte {
					t.Fatalf("unexpected helper call %d at pc=%d", ins.Constant, pc)
				}
				if regs[1] != ctxBase {
					t.Fatalf("bpf_skb_load_bytes bad ctx 0x%x", regs[1])
				}
				off := uint32(regs[2])
				dstAddr := regs[3]
				n := uint32(regs[4])
				if n == 0 || uint64(off)+uint64(n) > uint64(len(pkt)) {
					regs[0] = ^uint64(13) // -EFAULT (-14)
				} else {
					if dstAddr < stackBase || dstAddr+uint64(n) > stackBase+stackSize {
						t.Fatalf("bpf_skb_load_bytes dst out of stack: 0x%x len %d", dstAddr, n)
					}
					copy(stack[dstAddr-stackBase:dstAddr-stackBase+uint64(n)], pkt[off:off+n])
					regs[0] = 0
				}
				pc++
			case asm.Ja:
				pc += 1 + int(ins.Offset)
			default:
				var src uint64
				if ins.OpCode.Source() == asm.RegSource {
					src = regs[ins.Src]
				} else {
					src = uint64(int64(int32(ins.Constant)))
				}
				dst := regs[ins.Dst]
				is32 := cls == asm.Jump32Class
				var taken bool
				switch jmpOp {
				case asm.JEq:
					if is32 {
						taken = uint32(dst) == uint32(src)
					} else {
						taken = dst == src
					}
				case asm.JNE:
					if is32 {
						taken = uint32(dst) != uint32(src)
					} else {
						taken = dst != src
					}
				case asm.JGT:
					if is32 {
						taken = uint32(dst) > uint32(src)
					} else {
						taken = dst > src
					}
				case asm.JGE:
					if is32 {
						taken = uint32(dst) >= uint32(src)
					} else {
						taken = dst >= src
					}
				case asm.JLT:
					if is32 {
						taken = uint32(dst) < uint32(src)
					} else {
						taken = dst < src
					}
				case asm.JLE:
					if is32 {
						taken = uint32(dst) <= uint32(src)
					} else {
						taken = dst <= src
					}
				case asm.JSet:
					if is32 {
						taken = (uint32(dst) & uint32(src)) != 0
					} else {
						taken = (dst & src) != 0
					}
				case asm.JSGT:
					if is32 {
						taken = int32(dst) > int32(src)
					} else {
						taken = int64(dst) > int64(src)
					}
				case asm.JSGE:
					if is32 {
						taken = int32(dst) >= int32(src)
					} else {
						taken = int64(dst) >= int64(src)
					}
				case asm.JSLT:
					if is32 {
						taken = int32(dst) < int32(src)
					} else {
						taken = int64(dst) < int64(src)
					}
				case asm.JSLE:
					if is32 {
						taken = int32(dst) <= int32(src)
					} else {
						taken = int64(dst) <= int64(src)
					}
				default:
					t.Fatalf("unsupported jump op %v at pc=%d (%v)", jmpOp, pc, ins)
				}
				if taken {
					pc += 1 + int(ins.Offset)
				} else {
					pc++
				}
			}

		default:
			t.Fatalf("unsupported eBPF instruction class %v at pc=%d (%v)", cls, pc, ins)
		}
	}
	t.Fatal("eBPF program fell off end without EXIT")
	return 0
}

func makeIPv4Packet(proto uint8, ihlBytes int, frag uint16, sport, dport uint16) []byte {
	hdr := make([]byte, ihlBytes)
	hdr[0] = byte(0x40 | (ihlBytes / 4))
	binary.BigEndian.PutUint16(hdr[6:8], frag)
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(hdr[16:20], netip.MustParseAddr("192.0.2.53").AsSlice())

	var l4 []byte
	switch proto {
	case ipUDP:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		binary.BigEndian.PutUint16(l4[4:6], 8)
	case ipTCP:
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		l4[12] = 5 << 4
	default:
		l4 = make([]byte, 8)
	}
	pkt := append(hdr, l4...)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	return pkt
}

func makeIPv6Packet(next uint8, sport, dport uint16) []byte {
	hdr := make([]byte, 40)
	hdr[0] = 0x60
	hdr[6] = next
	hdr[7] = 64
	copy(hdr[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(hdr[24:40], netip.MustParseAddr("2001:db8::53").AsSlice())

	var l4 []byte
	switch next {
	case ipUDP:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		binary.BigEndian.PutUint16(l4[4:6], 8)
	case ipTCP:
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		l4[12] = 5 << 4
	default:
		l4 = make([]byte, 8)
	}
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(l4)))
	return append(hdr, l4...)
}

func wrapVLAN(innerEther uint16, pkt []byte) []byte {
	tag := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint16(tag[0:2], 100)
	binary.BigEndian.PutUint16(tag[2:4], innerEther)
	copy(tag[4:], pkt)
	return tag
}

func TestDNSFilterBytecodeSemantics(t *testing.T) {
	spec, err := loadDnsfilter()
	if err != nil {
		t.Fatal(err)
	}
	insns := spec.Programs["dns_filter"].Instructions

	badIHL := makeIPv4Packet(ipUDP, 20, 0, 53, 53)
	badIHL[0] = 0x43 // invalid IHL=12 (<20)

	cases := []struct {
		name  string
		ether uint16
		pkt   []byte
		want  bool
	}{
		{"ipv4 udp dport 53", etherIPv4, makeIPv4Packet(ipUDP, 20, 0x4000, 41234, 53), true},
		{"ipv4 udp sport 53", etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 53, 41234), true},
		{"ipv4 udp options ihl 28 dport 53", etherIPv4, makeIPv4Packet(ipUDP, 28, 0x4000, 41234, 53), true},
		{"ipv4 tcp dport 53", etherIPv4, makeIPv4Packet(ipTCP, 20, 0x4000, 41234, 53), true},
		{"ipv4 tcp sport 53", etherIPv4, makeIPv4Packet(ipTCP, 28, 0, 53, 41234), true},
		{"ipv4 udp non-53", etherIPv4, makeIPv4Packet(ipUDP, 20, 0x4000, 41234, 443), false},
		{"ipv4 tcp non-53", etherIPv4, makeIPv4Packet(ipTCP, 20, 0x4000, 41234, 443), false},
		{"ipv4 icmp", etherIPv4, makeIPv4Packet(1, 20, 0, 53, 53), false},
		{"ipv4 fragment mf", etherIPv4, makeIPv4Packet(ipUDP, 20, 0x2000, 41234, 53), false},
		{"ipv4 fragment offset", etherIPv4, makeIPv4Packet(ipUDP, 20, 0x0008, 41234, 53), false},
		{"ipv4 invalid ihl < 20", etherIPv4, badIHL, false},
		{"ipv4 truncated header", etherIPv4, make([]byte, 8), false},
		{"ipv4 truncated ports", etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 41234, 53)[:22], false},

		{"ipv6 udp dport 53", etherIPv6, makeIPv6Packet(ipUDP, 41234, 53), true},
		{"ipv6 udp sport 53", etherIPv6, makeIPv6Packet(ipUDP, 53, 41234), true},
		{"ipv6 tcp dport 53", etherIPv6, makeIPv6Packet(ipTCP, 41234, 53), true},
		{"ipv6 tcp sport 53", etherIPv6, makeIPv6Packet(ipTCP, 53, 41234), true},
		{"ipv6 udp non-53", etherIPv6, makeIPv6Packet(ipUDP, 41234, 853), false},
		{"ipv6 tcp non-53", etherIPv6, makeIPv6Packet(ipTCP, 41234, 443), false},
		{"ipv6 icmpv6", etherIPv6, makeIPv6Packet(58, 53, 53), false},
		{"ipv6 fragment hdr", etherIPv6, makeIPv6Packet(44, 53, 53), false},
		{"ipv6 hop-by-hop ext", etherIPv6, makeIPv6Packet(0, 0, 0), true},
		{"ipv6 routing ext", etherIPv6, makeIPv6Packet(43, 0, 0), true},
		{"ipv6 dest options ext", etherIPv6, makeIPv6Packet(60, 0, 0), true},
		{"ipv6 truncated header", etherIPv6, make([]byte, 4), false},
		{"ipv6 truncated ports", etherIPv6, makeIPv6Packet(ipUDP, 41234, 53)[:42], false},

		{"vlan ipv4 udp dport 53", etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0x4000, 41234, 53)), true},
		{"vlan ipv4 options sport 53", etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 28, 0, 53, 41234)), true},
		{"vlan ipv4 tcp dport 53", etherQinQ, wrapVLAN(etherIPv4, makeIPv4Packet(ipTCP, 20, 0, 41234, 53)), true},
		{"vlan ipv4 non-53", etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 41234, 443)), false},
		{"vlan ipv4 fragment", etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0x2000, 41234, 53)), false},
		{"vlan ipv6 udp dport 53", etherVLAN, wrapVLAN(etherIPv6, makeIPv6Packet(ipUDP, 41234, 53)), true},
		{"vlan ipv6 tcp sport 53", etherQinQ, wrapVLAN(etherIPv6, makeIPv6Packet(ipTCP, 53, 41234)), true},
		{"vlan ipv6 non-53", etherVLAN, wrapVLAN(etherIPv6, makeIPv6Packet(ipUDP, 41234, 443)), false},
		{"vlan ipv6 ext hdr", etherVLAN, wrapVLAN(etherIPv6, makeIPv6Packet(60, 0, 0)), true},
		{"double vlan qinq dns", etherQinQ, wrapVLAN(etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 41234, 53))), true},
		{"double vlan qinq non-53", etherQinQ, wrapVLAN(etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 41234, 443))), false},
		{"triple vlan passthrough", etherQinQ, wrapVLAN(etherVLAN, wrapVLAN(etherVLAN, wrapVLAN(etherIPv4, makeIPv4Packet(ipUDP, 20, 0, 41234, 53)))), true},
		{"vlan arp", etherVLAN, wrapVLAN(0x0806, make([]byte, 28)), false},
		{"vlan truncated", etherVLAN, []byte{0x00, 0x64}, false},
		{"arp", 0x0806, make([]byte, 28), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalEBPF(t, insns, tc.ether, tc.pkt) > 0
			if got != tc.want {
				t.Fatalf("dns_filter returned %v, want %v", got, tc.want)
			}
		})
	}
}
