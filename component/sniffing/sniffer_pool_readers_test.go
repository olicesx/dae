/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"runtime"
	"testing"
	"time"
)

// Close must not recycle a sniffer while a Read call is in flight: a reader
// blocked on dataReady is woken by Close and only later takes readMu, so a
// recycled struct could be reset with the next connection's buffer before it
// returns, and the old reader would consume that connection's bytes.
func TestCloseDoesNotRecycleSnifferWithInFlightReader(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)

	s := NewPacketSniffer(nil, time.Second)
	s.readers.Add(1) // a Read call that has started but not returned
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	next := NewPacketSniffer([]byte("next-connection"), time.Second)
	t.Cleanup(func() { _ = next.Close() })
	if next == s {
		t.Fatal("Close returned a sniffer with an in-flight Read to the pool")
	}

	// Once the reader is gone, a later Close is free to recycle the struct.
	s.readers.Add(-1)
}
