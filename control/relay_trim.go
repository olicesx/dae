/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"runtime/debug"
	"sync"
	"time"
)

// relayTrimPeakFloor is the number of simultaneously relayed connections a
// burst must reach before its collapse is worth a collection. Below it the
// heap a burst leaves behind is smaller than the cost of noticing.
const relayTrimPeakFloor = 256

// relayTrimmer hands the heap a finished connection burst leaves behind back
// to the OS.
//
// The Go runtime frees garbage at the next collection but returns the pages
// through a background scavenger capped at about one percent of a CPU, so the
// RSS of a collapsed burst takes minutes to settle although nothing live
// remains of it. One debug.FreeOSMemory settles it in seconds. That is a full
// collection plus a scavenge, so the trim only answers a collapse from a peak
// of at least relayTrimPeakFloor relays, runs at most once per interval, and
// never runs on the relay path itself.
type relayTrimmer struct {
	interval time.Duration
	free     func()

	mu       sync.Mutex
	active   int
	peak     int
	lastTrim time.Time
	timer    *time.Timer
}

func newRelayTrimmer(interval time.Duration, free func()) *relayTrimmer {
	return &relayTrimmer{interval: interval, free: free}
}

// relayTrim tracks the TCP relays in flight; UDP endpoints are left out
// because the NAT timeout already bounds them.
var relayTrim = newRelayTrimmer(time.Minute, debug.FreeOSMemory)

// snapshot returns the relays in flight and the peak since the last trim.
func (t *relayTrimmer) snapshot() (active, peak int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active, t.peak
}

// enter accounts one more relay in flight.
func (t *relayTrimmer) enter() {
	t.mu.Lock()
	t.active++
	if t.active > t.peak {
		t.peak = t.active
	}
	// A new burst makes a trim that was waiting for the interval stale.
	if t.timer != nil && t.active*4 > t.peak {
		t.timer.Stop()
		t.timer = nil
	}
	t.mu.Unlock()
}

// leave accounts one relay fewer and trims when the burst has collapsed.
func (t *relayTrimmer) leave() {
	t.mu.Lock()
	if t.active > 0 {
		t.active--
	}
	t.trimLocked()
	t.mu.Unlock()
}

// trimLocked trims now when the burst has collapsed and the interval has
// passed, and schedules the trim for when it does otherwise.
func (t *relayTrimmer) trimLocked() {
	if t.peak < relayTrimPeakFloor || t.active*4 > t.peak {
		return
	}
	if wait := t.interval - time.Since(t.lastTrim); wait > 0 {
		if t.timer == nil {
			t.timer = time.AfterFunc(wait, t.fire)
		}
		return
	}
	t.trimNowLocked()
}

// fire is the scheduled trim: it still honors a burst that resumed meanwhile.
func (t *relayTrimmer) fire() {
	t.mu.Lock()
	t.timer = nil
	if t.peak < relayTrimPeakFloor || t.active*4 > t.peak {
		t.mu.Unlock()
		return
	}
	t.trimNowLocked()
	t.mu.Unlock()
}

func (t *relayTrimmer) trimNowLocked() {
	t.lastTrim = time.Now()
	t.peak = t.active
	// The collection blocks until it is done; the relay must not wait for it.
	go t.free()
}
