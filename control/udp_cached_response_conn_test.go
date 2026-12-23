/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"testing"
)

// A cached response socket is bound to the reply source address of the peer it
// was created for. Proxy-backed dialers may report a reply from a different
// address (the initial reply guard is skipped for them), so a slot hit must
// not reuse a socket bound to the previous peer's address.
func TestTryCachedResponseConnRejectsBindAddrMismatch(t *testing.T) {
	replySource := netip.MustParseAddrPort("203.0.113.1:53")
	client := netip.MustParseAddrPort("198.51.100.1:40000")
	cached := &Anyfrom{
		lAddr:  netip.MustParseAddrPort("203.0.113.9:53"),
		soMark: 7,
	}
	var cleared *Anyfrom
	hit := tryCachedResponseConn(nil, []byte("x"), client, replySource, client, 7, false, false, "slot",
		func() *Anyfrom { return cached },
		func(c *Anyfrom) { cleared = c })
	if hit {
		t.Fatal("a socket bound to another reply source must not be used")
	}
	if cleared != cached {
		t.Fatal("the mismatched cached socket must be evicted")
	}
}

// A cached socket with no recorded bind address (test fixtures constructed
// without the pool) keeps the old mark-only check.
func TestTryCachedResponseConnMarkMismatchEvicts(t *testing.T) {
	addr := netip.MustParseAddrPort("203.0.113.1:53")
	cached := &Anyfrom{soMark: 1}
	var cleared *Anyfrom
	hit := tryCachedResponseConn(nil, []byte("x"), addr, addr, addr, 2, false, false, "slot",
		func() *Anyfrom { return cached },
		func(c *Anyfrom) { cleared = c })
	if hit || cleared != cached {
		t.Fatalf("mark mismatch must evict the cached socket (hit=%v cleared=%v)", hit, cleared == cached)
	}
}
