/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"
)

// discardAwareTask reports whether it was run or discarded.
type discardAwareTask struct{ ran, discarded chan struct{} }

func (t discardAwareTask) Run()     { t.ran <- struct{}{} }
func (t discardAwareTask) Discard() { t.discarded <- struct{}{} }

// TestUdpTaskPoolIdleRetirementKeepsAcceptedTask pins the idle-expiry window
// of a flow queue: an EmitTask that lands after the convoy's lock-free idle
// pre-check and before its retirement CAS must run, not be discarded with
// the retiring queue, and must stay out of the drop accounting.
func TestUdpTaskPoolIdleRetirementKeepsAcceptedTask(t *testing.T) {
	pool := NewUdpTaskPool()
	t.Cleanup(pool.Close)
	key := udpTaskPoolTestKey()
	first := make(chan struct{})
	if !pool.EmitTask(key, udpTaskFunc(func() { close(first) })) {
		t.Fatal("first task rejected")
	}
	<-first

	// Hold the convoy between its pre-check and retireIfIdle.
	gate := make(chan *UdpTaskQueue, 1)
	release := make(chan struct{})
	pool.trace.Store(&udpTaskQueueTrace{beforeRetire: func(q *UdpTaskQueue) {
		gate <- q
		<-release
	}})
	var q *UdpTaskQueue
	select {
	case q = <-gate:
	case <-time.After(2 * time.Second):
		t.Fatal("queue did not reach idle retirement")
	}

	second := discardAwareTask{ran: make(chan struct{}, 1), discarded: make(chan struct{}, 1)}
	if !pool.EmitTask(key, second) {
		t.Fatal("second task rejected while its queue was retiring")
	}
	close(release)
	select {
	case <-second.ran:
	case <-second.discarded:
		t.Fatal("accepted task discarded with the retiring queue")
	case <-time.After(2 * time.Second):
		t.Fatal("accepted task never ran")
	}
	select {
	case <-q.done:
		t.Fatal("queue retired while it still held the accepted task")
	default:
	}
	if n := pool.DroppedTasks(); n != 0 {
		t.Fatalf("DroppedTasks() = %d, want 0", n)
	}
}
