/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// fakeFree counts trims and signals each one.
type fakeFree struct {
	calls atomic.Int32
	done  chan struct{}
}

func newFakeFree() *fakeFree { return &fakeFree{done: make(chan struct{}, 64)} }

func (f *fakeFree) free() {
	f.calls.Add(1)
	f.done <- struct{}{}
}

func (f *fakeFree) await(t *testing.T, want int32) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if f.calls.Load() >= want {
			return
		}
		select {
		case <-f.done:
		case <-deadline:
			t.Fatalf("trims=%d want=%d", f.calls.Load(), want)
		}
	}
}

// quiet fails if a trim lands within d. The trim runs on its own goroutine,
// so a done signal may still be in flight from an earlier, awaited trim;
// only the count matters.
func (f *fakeFree) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	before := f.calls.Load()
	time.Sleep(d)
	if after := f.calls.Load(); after != before {
		t.Fatalf("unexpected trim (calls=%d, want %d)", after, before)
	}
}

func burst(t *relayTrimmer, n int) {
	for range n {
		t.enter()
	}
	for range n {
		t.leave()
	}
}

func TestRelayTrimmerIgnoresSmallBursts(t *testing.T) {
	free := newFakeFree()
	trim := newRelayTrimmer(time.Millisecond, free.free)
	for range 3 {
		burst(trim, relayTrimPeakFloor/2)
	}
	free.quiet(t, 20*time.Millisecond)
	if active, _ := trim.snapshot(); active != 0 {
		t.Fatalf("active=%d", active)
	}
}

func TestRelayTrimmerTrimsWhenBurstCollapses(t *testing.T) {
	free := newFakeFree()
	trim := newRelayTrimmer(time.Millisecond, free.free)
	for range relayTrimPeakFloor {
		trim.enter()
	}
	// Down to a quarter of the peak plus one relay: not a collapse yet.
	for range relayTrimPeakFloor - relayTrimPeakFloor/4 - 1 {
		trim.leave()
	}
	free.quiet(t, 20*time.Millisecond)
	trim.leave()
	free.await(t, 1)
	for range relayTrimPeakFloor / 4 {
		trim.leave()
	}
	free.quiet(t, 20*time.Millisecond)
	if got := free.calls.Load(); got != 1 {
		t.Fatalf("trims=%d want=1", got)
	}
	if active, peak := trim.snapshot(); active != 0 || peak != relayTrimPeakFloor/4 {
		t.Fatalf("after the trim active=%d peak=%d, want 0 and the active count at trim time (%d)", active, peak, relayTrimPeakFloor/4)
	}
}

func TestRelayTrimmerRateLimitsAndDefersTheNextTrim(t *testing.T) {
	free := newFakeFree()
	trim := newRelayTrimmer(150*time.Millisecond, free.free)
	burst(trim, relayTrimPeakFloor)
	free.await(t, 1)
	// A second collapse inside the interval is not lost, only deferred.
	burst(trim, relayTrimPeakFloor)
	free.quiet(t, 50*time.Millisecond)
	free.await(t, 2)
}

func TestRelayTrimmerResumedBurstCancelsDeferredTrim(t *testing.T) {
	free := newFakeFree()
	trim := newRelayTrimmer(time.Hour, free.free)
	burst(trim, relayTrimPeakFloor)
	free.await(t, 1)
	// The next collapse inside the interval is deferred for the whole
	// interval; a burst that resumes before it makes the deferred trim stale.
	burst(trim, relayTrimPeakFloor)
	trim.mu.Lock()
	deferred := trim.timer
	trim.mu.Unlock()
	if deferred == nil {
		t.Fatal("no deferred trim was scheduled")
	}
	for range relayTrimPeakFloor / 2 {
		trim.enter()
	}
	trim.mu.Lock()
	pending := trim.timer
	trim.mu.Unlock()
	if pending != nil {
		t.Fatal("the resumed burst left the deferred trim armed")
	}
	if deferred.Stop() {
		t.Fatal("the deferred trim was dropped without being stopped")
	}
	free.quiet(t, 20*time.Millisecond)
	if got := free.calls.Load(); got != 1 {
		t.Fatalf("trims=%d want=1", got)
	}
}

func TestRelayTrimmerCountsRelayCoreRuns(t *testing.T) {
	orig := relayTrim
	trim := newRelayTrimmer(time.Hour, func() {})
	relayTrim = trim
	t.Cleanup(func() { relayTrim = orig })

	const conns = 8
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, conns)
	for range conns {
		core := newRelayCore(&blockingMockConn{}, &blockingMockConn{}, nil, nil)
		core.idleTimeout = time.Hour
		core.idleCheckPeriod = time.Hour
		go func() {
			defer func() { done <- struct{}{} }()
			_ = core.run(ctx)
		}()
	}
	deadline := time.After(5 * time.Second)
	for {
		if active, peak := trim.snapshot(); active == conns {
			if peak != conns {
				t.Fatalf("peak=%d want=%d", peak, conns)
			}
			break
		}
		// Nothing signals an enter; poll.
		select {
		case <-done:
			t.Fatalf("a relay finished before all %d were in flight", conns)
		case <-deadline:
			active, _ := trim.snapshot()
			t.Fatalf("active=%d want=%d", active, conns)
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	for range conns {
		select {
		case <-done:
		case <-deadline:
			t.Fatalf("a relay did not finish after cancel: active=%d", func() int { a, _ := trim.snapshot(); return a }())
		}
	}
	if active, _ := trim.snapshot(); active != 0 {
		t.Fatalf("active=%d after every relay finished", active)
	}
}
