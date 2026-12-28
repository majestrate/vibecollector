//go:build linux

package dnshist

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSelectCaptureInterfacesSkipsBridgeSlaves(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "lan0", Flags: net.FlagUp},
		{Index: 3, Name: "enp6s0", Flags: net.FlagUp},
		{Index: 4, Name: "enp7s0", Flags: net.FlagUp},
		{Index: 5, Name: "veth1", Flags: net.FlagUp},
		{Index: 6, Name: "wg0", Flags: net.FlagUp},
		{Index: 7, Name: "down0", Flags: 0},
		{Index: 8, Name: "brdown", Flags: 0},
		{Index: 9, Name: "orphan0", Flags: net.FlagUp},
	}
	masters := map[string]string{
		"enp6s0":  "lan0",
		"enp7s0":  "lan0",
		"veth1":   "lan0",
		"orphan0": "brdown", // master bridge is down, so orphan0 stays captured
	}
	selected := selectCaptureInterfaces(ifaces, func(name string) string {
		return masters[name]
	})
	var names []string
	for _, iface := range selected {
		names = append(names, iface.Name)
	}
	want := []string{"lo", "lan0", "wg0", "orphan0"}
	if !slices.Equal(names, want) {
		t.Fatalf("selected = %v, want %v", names, want)
	}
}

func TestSysfsMasterRecognizesBridgeAndBondOnly(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{
		"lan0/bridge",
		"bond0/bonding",
		"vrf0",
		"enp6s0",
		"eth1",
		"vrfslave0",
		"standalone0",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"enp6s0/master":    "../lan0",
		"eth1/master":      "../bond0",
		"vrfslave0/master": "../vrf0",
	}
	for dst, target := range links {
		if err := os.Symlink(target, filepath.Join(root, dst)); err != nil {
			t.Fatal(err)
		}
	}

	if got := sysfsMaster(root, "enp6s0"); got != "lan0" {
		t.Fatalf("bridge slave master = %q, want lan0", got)
	}
	if got := sysfsMaster(root, "eth1"); got != "bond0" {
		t.Fatalf("bond slave master = %q, want bond0", got)
	}
	if got := sysfsMaster(root, "vrfslave0"); got != "" {
		t.Fatalf("vrf slave master = %q, want empty", got)
	}
	if got := sysfsMaster(root, "standalone0"); got != "" {
		t.Fatalf("standalone master = %q, want empty", got)
	}
}

func TestDrainEventsBatchesBySizeAndInterval(t *testing.T) {
	events := make(chan Event, 16)
	flushed := make(chan int, 8)
	var failures int

	done := make(chan error, 1)
	go func() {
		done <- drainEvents(events, 3, 25*time.Millisecond, func(batch []Event) error {
			flushed <- len(batch)
			return nil
		}, func() {
			failures++
		})
	}()

	msg := &Message{ID: 1}
	// First 3 events should flush immediately by batch size.
	for range 3 {
		events <- Event{Message: msg}
	}
	select {
	case n := <-flushed:
		if n != 3 {
			t.Fatalf("first flush size = %d, want 3", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for size-triggered flush")
	}

	// Next 2 events (one failure) should flush together via interval timer.
	events <- Event{Message: msg}
	events <- Event{Failure: "bad"}
	select {
	case n := <-flushed:
		if n != 2 {
			t.Fatalf("interval flush size = %d, want 2", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for interval-triggered flush")
	}

	// Final event flushed on channel close.
	events <- Event{Message: msg}
	close(events)

	select {
	case n := <-flushed:
		if n != 1 {
			t.Fatalf("close flush size = %d, want 1", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for close flush")
	}
	if err := <-done; err != nil {
		t.Fatalf("drainEvents: %v", err)
	}
	if failures != 1 {
		t.Fatalf("failures = %d, want 1", failures)
	}
}
