//go:build linux

package bpf

// Regenerate the embedded BPF objects after editing dnsfilter.bpf.c.
// Build dependencies: clang, llvm, libbpf-dev, linux-libc-dev.
// The BPF target does not search Debian's multiarch asm/ directory, so
// internal/dnshist/bpf/include/asm/ forwards types.h, bitsperlong.h, and
// posix_types.h directly to <asm-generic/...>, keeping generation
// architecture-independent.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.0 -target bpfel,bpfeb -tags linux -output-suffix _gen dnsfilter dnsfilter.bpf.c -- -O2 -g -Wall -mcpu=v3 -I./include -I/usr/include
