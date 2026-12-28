//go:build linux

// Package bpf builds and loads the Linux eBPF socket filter used by dnshist
// packet capture to drop non-port-53 traffic in the kernel before delivery to
// userspace.
package bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Filter holds a loaded Linux eBPF socket filter program ready to attach to
// AF_PACKET sockets. Call Close when capture stops to release the kernel
// program descriptor.
type Filter struct {
	objs *dnsfilterObjects
}

// Load loads and verifies the embedded DNS port-53 eBPF socket filter in the
// kernel. On kernels with unprivileged_bpf_disabled enabled, the process needs
// CAP_BPF (or CAP_SYS_ADMIN). When the kernel verifier rejects the program,
// the returned error includes the verifier log.
func Load() (*Filter, error) {
	objs := &dnsfilterObjects{}
	if err := loadDnsfilterObjects(objs, nil); err != nil {
		return nil, loadError(err)
	}
	return &Filter{objs: objs}, nil
}

// Attach installs the loaded eBPF socket filter on socket file descriptor fd
// using SO_ATTACH_BPF. The kernel holds its own reference to the program for
// the lifetime of the socket. Returns an error if f is nil or closed, or if
// setsockopt fails.
func (f *Filter) Attach(fd int) error {
	if f == nil || f.objs == nil || f.objs.DnsFilter == nil {
		return errors.New("dnshist/bpf: filter is not loaded")
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, f.objs.DnsFilter.FD()); err != nil {
		return fmt.Errorf("dnshist/bpf: attach socket filter: %w", err)
	}
	return nil
}

// Close releases the underlying eBPF program descriptor. A nil Filter is a
// no-op and returns nil.
func (f *Filter) Close() error {
	if f == nil || f.objs == nil {
		return nil
	}
	err := f.objs.Close()
	f.objs = nil
	return err
}

func loadError(err error) error {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return fmt.Errorf("dnshist/bpf: load filter:\n%+v", ve)
	}
	return fmt.Errorf("dnshist/bpf: load filter: %w", err)
}
