//go:build !linux

// Package bpf provides the DNS port-53 eBPF socket filter on Linux.
package bpf

import "errors"

// Filter is unavailable off Linux.
type Filter struct{}

// Load returns an error on platforms without Linux eBPF socket filters.
func Load() (*Filter, error) {
	return nil, errors.New("dnshist/bpf: socket filter requires linux")
}

// Attach returns an error on platforms without Linux eBPF socket filters.
func (f *Filter) Attach(fd int) error {
	return errors.New("dnshist/bpf: socket filter requires linux")
}

// Close is a no-op off Linux.
func (f *Filter) Close() error {
	return nil
}
