package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestScheduledVacuumsRunSerially(t *testing.T) {
	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		mu          sync.Mutex
		order       []string
	)
	record := func(name string, fail bool) func(context.Context) error {
		return func(ctx context.Context) error {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			inFlight.Add(-1)
			if fail {
				return errors.New("forced failure")
			}
			return nil
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runScheduledVacuums(ctx, 10*time.Millisecond, []vacuumPass{
			{errMsg: "sqlite vacuum", run: record("flow", true)},
			{errMsg: "dns vacuum", run: record("dns", false)},
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(order)
		mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runScheduledVacuums: %v", err)
	}

	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent vacuums = %d, want 1", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) < 4 {
		t.Fatalf("expected at least 4 passes, got %v", order)
	}
	for i := 0; i < 4; i += 2 {
		if order[i] != "flow" || order[i+1] != "dns" {
			t.Fatalf("expected alternating serial flow->dns passes, got %v", order)
		}
	}
}
