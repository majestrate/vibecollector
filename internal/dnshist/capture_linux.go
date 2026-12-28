//go:build linux

package dnshist

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/majestrate/vibecollector/internal/dnshist/bpf"
	"golang.org/x/sys/unix"
)

const (
	dnsBatchSize     = 256
	dnsBatchInterval = 250 * time.Millisecond
)

// Capture reads port-53 packets on every up interface and writes decoded events.
type Capture struct {
	db       *DB
	filter   *bpf.Filter
	fds      []int
	ifaces   []string
	loopback []bool
	captured atomic.Int64
	dropped  atomic.Int64
	failures atomic.Int64
	session  int64
}

// StartCapture opens one AF_PACKET socket per up interface (skipping bridge
// and bond slaves whose master interface is also up), attaches the compiled
// eBPF socket filter for UDP and TCP port 53, begins a session, and reads
// until ctx is canceled. The caller must have permission to open packet
// sockets and load eBPF socket filters (CAP_NET_RAW, CAP_NET_ADMIN, CAP_BPF).
// A failure to load the filter or open any selected interface returns that
// error and writes nothing.
func StartCapture(ctx context.Context, db *DB) (*Capture, error) {
	if db == nil {
		return nil, fmt.Errorf("dnshist: nil db")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	selected := selectCaptureInterfaces(ifaces, func(name string) string {
		return sysfsMaster("/sys/class/net", name)
	})
	if len(selected) == 0 {
		return nil, fmt.Errorf("dnshist: no up interface")
	}
	filter, err := bpf.Load()
	if err != nil {
		return nil, fmt.Errorf("dnshist: %w", err)
	}
	c := &Capture{db: db, filter: filter}
	for _, iface := range selected {
		fd, err := openPacket(iface.Index, filter)
		if err != nil {
			c.closeFDs()
			return nil, fmt.Errorf("dnshist: capture %s: %w", iface.Name, err)
		}
		c.fds = append(c.fds, fd)
		c.ifaces = append(c.ifaces, iface.Name)
		c.loopback = append(c.loopback, iface.Flags&net.FlagLoopback != 0)
	}
	id, err := db.BeginSession(ctx)
	if err != nil {
		c.closeFDs()
		return nil, err
	}
	c.session = id
	return c, nil
}

// selectCaptureInterfaces returns the up interfaces to bind packet sockets on.
// Bridge and bond member interfaces are skipped when their master interface is
// also up, because the master interface already observes their traffic.
func selectCaptureInterfaces(ifaces []net.Interface, masterOf func(string) string) []net.Interface {
	up := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 {
			up[iface.Name] = true
		}
	}
	out := make([]net.Interface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if masterOf != nil {
			if master := masterOf(iface.Name); master != "" && up[master] {
				continue
			}
		}
		out = append(out, iface)
	}
	return out
}

// sysfsMaster returns the name of a bridge or bonding master interface for
// name under sysClassNet (normally "/sys/class/net"), or "" when name is not
// enslaved to a bridge or bond.
func sysfsMaster(sysClassNet, name string) string {
	target, err := os.Readlink(filepath.Join(sysClassNet, name, "master"))
	if err != nil {
		return ""
	}
	master := filepath.Base(target)
	if master == "" || master == "." || master == string(filepath.Separator) {
		return ""
	}
	for _, kind := range []string{"bridge", "bonding"} {
		if info, err := os.Stat(filepath.Join(sysClassNet, master, kind)); err == nil && info.IsDir() {
			return master
		}
	}
	return ""
}

func openPacket(ifindex int, filter *bpf.Filter) (int, error) {
	// Open unbound with protocol 0 so no packets queue before the eBPF filter is attached.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := filter.Attach(fd); err != nil {
		unix.Close(fd)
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
	writeErr := drainEvents(events, dnsBatchSize, dnsBatchInterval, func(batch []Event) error {
		return c.db.WriteBatch(context.Background(), batch)
	}, func() {
		c.failures.Add(1)
	})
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

// drainEvents groups incoming events into batches of up to batchSize or at most
// flushEvery old and passes each batch to flush. When no events are buffered,
// no timer runs. It returns the first non-nil flush error after draining events.
func drainEvents(events <-chan Event, batchSize int, flushEvery time.Duration, flush func([]Event) error, onFailure func()) error {
	if batchSize < 1 {
		batchSize = 1
	}
	if flushEvery <= 0 {
		flushEvery = dnsBatchInterval
	}
	batch := make([]Event, 0, batchSize)
	var (
		timer    *time.Timer
		timerCh  <-chan time.Time
		writeErr error
	)
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerCh = nil
	}
	doFlush := func() {
		stopTimer()
		if len(batch) == 0 {
			return
		}
		if err := flush(batch); err != nil && writeErr == nil {
			writeErr = err
		}
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				doFlush()
				return writeErr
			}
			if ev.Message == nil && onFailure != nil {
				onFailure()
			}
			if len(batch) == 0 {
				if timer == nil {
					timer = time.NewTimer(flushEvery)
				} else {
					timer.Reset(flushEvery)
				}
				timerCh = timer.C
			}
			batch = append(batch, ev)
			if len(batch) >= batchSize {
				doFlush()
			}
		case <-timerCh:
			timerCh = nil
			doFlush()
		}
	}
}

func (c *Capture) closeFDs() {
	for _, fd := range c.fds {
		unix.Close(fd)
	}
	c.fds = nil
	if c.filter != nil {
		_ = c.filter.Close()
		c.filter = nil
	}
}

func ntohs(v uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], v)
	return binary.BigEndian.Uint16(b[:])
}
