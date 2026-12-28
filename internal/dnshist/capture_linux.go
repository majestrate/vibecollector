//go:build linux

package dnshist

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Capture reads port-53 packets on every up interface and writes decoded events.
type Capture struct {
	db       *DB
	fds      []int
	ifaces   []string
	loopback []bool
	captured atomic.Int64
	dropped  atomic.Int64
	failures atomic.Int64
	session  int64
}

// StartCapture opens one AF_PACKET socket per up interface, begins a session,
// and reads until ctx is canceled. The caller must have permission to open
// packet sockets. A failure to open every interface returns that error and
// writes nothing.
func StartCapture(ctx context.Context, db *DB) (*Capture, error) {
	if db == nil {
		return nil, fmt.Errorf("dnshist: nil db")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	c := &Capture{db: db}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		fd, err := openPacket(iface.Index)
		if err != nil {
			c.closeFDs()
			return nil, fmt.Errorf("dnshist: capture %s: %w", iface.Name, err)
		}
		c.fds = append(c.fds, fd)
		c.ifaces = append(c.ifaces, iface.Name)
		c.loopback = append(c.loopback, iface.Flags&net.FlagLoopback != 0)
	}
	if len(c.fds) == 0 {
		return nil, fmt.Errorf("dnshist: no up interface")
	}
	id, err := db.BeginSession(ctx)
	if err != nil {
		c.closeFDs()
		return nil, err
	}
	c.session = id
	return c, nil
}

func openPacket(ifindex int) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifindex}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	_ = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &unix.PacketMreq{
		Ifindex: int32(ifindex),
		Type:    unix.PACKET_MR_PROMISC,
	})
	tv := unix.Timeval{Sec: 0, Usec: 250000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd, nil
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// Run reads packets until ctx is canceled, then ends the session.
func (c *Capture) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	events := make(chan Event, 1024)
	errc := make(chan error, len(c.fds))
	for i, fd := range c.fds {
		wg.Add(1)
		go func(fd int, iface string, isLoopback bool) {
			defer wg.Done()
			dec := NewDecoder()
			buf := make([]byte, 65535)
			for {
				if ctx.Err() != nil {
					return
				}
				n, from, err := unix.Recvfrom(fd, buf, 0)
				if err != nil {
					if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
						continue
					}
					if ctx.Err() != nil {
						return
					}
					errc <- err
					return
				}
				sll, _ := from.(*unix.SockaddrLinklayer)
				if isLoopback && sll != nil && sll.Pkttype == unix.PACKET_OUTGOING {
					continue
				}
				ether := uint16(0)
				if sll != nil {
					ether = ntohs(sll.Protocol)
				}
				evs := dec.Decode(time.Now().UTC(), iface, ether, buf[:n])
				if len(evs) == 0 {
					continue
				}
				c.captured.Add(1)
				for _, ev := range evs {
					select {
					case events <- ev:
					default:
						c.dropped.Add(1)
					}
				}
			}
		}(fd, c.ifaces[i], c.loopback[i])
	}
	go func() {
		wg.Wait()
		close(events)
	}()
	var writeErr error
	for ev := range events {
		if ev.Message == nil {
			c.failures.Add(1)
		}
		if err := c.db.Write(context.Background(), ev); err != nil && writeErr == nil {
			writeErr = err
		}
	}
	c.closeFDs()
	_ = c.db.EndSession(context.Background(), c.session, c.captured.Load(), c.dropped.Load(), c.failures.Load())
	select {
	case err := <-errc:
		if writeErr == nil {
			writeErr = err
		}
	default:
	}
	return writeErr
}

func (c *Capture) closeFDs() {
	for _, fd := range c.fds {
		unix.Close(fd)
	}
	c.fds = nil
}

func ntohs(v uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], v)
	return binary.BigEndian.Uint16(b[:])
}
