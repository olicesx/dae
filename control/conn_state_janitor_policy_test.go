/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

// tcpBackstopEntry builds the conn_state value the janitor sees for a TCP
// entry last seen age ago on the CLOCK_MONOTONIC base. A negative age leaves
// LastSeenNs unstamped. The thresholds come from the production values, so
// the tests fail if a backstop or a branch changes meaning.
func tcpBackstopEntry(nowNano int64, age time.Duration, state uint8, hasRouting bool, outbound consts.OutboundIndex) bpfConnState {
	return tcpBackstopEntryMark(nowNano, age, state, hasRouting, outbound, 0)
}

func tcpBackstopEntryMark(nowNano int64, age time.Duration, state uint8, hasRouting bool, outbound consts.OutboundIndex, mark uint32) bpfConnState {
	value := bpfConnState{State: state}
	if age >= 0 {
		value.LastSeenNs = uint64(nowNano - int64(age))
	}
	if hasRouting {
		value.Meta.Data.HasRouting = 1
	}
	value.Meta.Data.Outbound = uint8(outbound)
	value.Meta.Data.Mark = mark
	return value
}

func TestTCPConnStateExpired(t *testing.T) {
	const (
		sec     = time.Second
		active  = 0 // ACTIVE is the zero value of conn_state.state
		nowNano = int64(1) << 40
	)
	backstops := tcpConnStateBackstopsFor(false)
	// Any index past DIRECT and BLOCK is a routed, forwarded verdict.
	forwarded := consts.OutboundUserDefinedMin

	cases := []struct {
		name    string
		value   bpfConnState
		expired bool
	}{
		{"established, seen just now", tcpBackstopEntry(nowNano, 0, active, true, forwarded), false},
		{"closing inside its grace", tcpBackstopEntry(nowNano, backstops.closing-sec, tcpConnStateClosing, true, forwarded), false},
		{"closing past its grace", tcpBackstopEntry(nowNano, backstops.closing+sec, tcpConnStateClosing, true, forwarded), true},
		{"routing-less inside its backstop", tcpBackstopEntry(nowNano, backstops.routingless/2, active, false, consts.OutboundDirect), false},
		{"routing-less past its backstop", tcpBackstopEntry(nowNano, backstops.routingless+sec, active, false, consts.OutboundDirect), true},
		{"blocked inside its backstop", tcpBackstopEntry(nowNano, backstops.blocked-sec, active, true, consts.OutboundBlock), false},
		// Still inside the unpinned backstop: BLOCK brings its own, shorter age.
		{"blocked past its backstop", tcpBackstopEntry(nowNano, backstops.blocked+sec, active, true, consts.OutboundBlock), true},
		{"forwarded unpinned inside its backstop", tcpBackstopEntry(nowNano, backstops.unpinned-sec, active, true, forwarded), false},
		{"forwarded unpinned past its backstop", tcpBackstopEntry(nowNano, backstops.unpinned+sec, active, true, forwarded), true},
		// ROUTED DIRECT with mark 0 is behavior-neutral when missing: the
		// kernel's stateless fallback passes it, so it follows the unpinned
		// backstop.
		{"direct without mark inside unpinned", tcpBackstopEntryMark(nowNano, backstops.unpinned-sec, active, true, consts.OutboundDirect, 0), false},
		{"direct without mark past unpinned", tcpBackstopEntryMark(nowNano, backstops.unpinned+sec, active, true, consts.OutboundDirect, 0), true},
		// ROUTED DIRECT with a non-zero mark stays until its long idle backstop.
		{"direct marked past unpinned", tcpBackstopEntryMark(nowNano, backstops.unpinned+sec, active, true, consts.OutboundDirect, 0x80), false},
		{"direct marked inside direct backstop", tcpBackstopEntryMark(nowNano, backstops.direct-sec, active, true, consts.OutboundDirect, 0x80), false},
		{"direct marked past direct backstop", tcpBackstopEntryMark(nowNano, backstops.direct+sec, active, true, consts.OutboundDirect, 0x80), true},
		{"direct marked idle for a day", tcpBackstopEntryMark(nowNano, 24*time.Hour, active, true, consts.OutboundDirect, 0x80), false},
		{"never stamped", tcpBackstopEntry(nowNano, -1, active, true, forwarded), true},
	}
	for _, tc := range cases {
		if got := tcpConnStateExpired(&tc.value, nowNano, backstops); got != tc.expired {
			t.Errorf("%s: tcpConnStateExpired = %v, want %v", tc.name, got, tc.expired)
		}
	}

	// A freshly booted host has a monotonic clock younger than every backstop.
	// An entry the kernel never stamped must still read as infinitely old;
	// subtracting its zero timestamp from a small clock would make it look
	// young and let it survive until uptime passed the backstop.
	freshBootNano := int64(time.Minute)
	neverStamped := tcpBackstopEntry(freshBootNano, -1, active, true, forwarded)
	if !tcpConnStateExpired(&neverStamped, freshBootNano, backstops) {
		t.Error("never-stamped entry must expire even when the monotonic clock is younger than the backstop")
	}
}

func TestTCPConnStateBackstopsHalveUnderPressure(t *testing.T) {
	const nowNano = int64(1) << 40
	steady := tcpConnStateBackstopsFor(false)
	pressure := tcpConnStateBackstopsFor(true)
	for name, pair := range map[string][2]time.Duration{
		"closing":     {steady.closing, pressure.closing},
		"routingless": {steady.routingless, pressure.routingless},
		"blocked":     {steady.blocked, pressure.blocked},
		"unpinned":    {steady.unpinned, pressure.unpinned},
		"direct":      {steady.direct, pressure.direct},
	} {
		if pair[1] != pair[0]/2 {
			t.Errorf("%s backstop under pressure = %v, want half of %v", name, pair[1], pair[0])
		}
	}

	blocked := tcpBackstopEntry(nowNano, steady.blocked-time.Second, 0, true, consts.OutboundBlock)
	if tcpConnStateExpired(&blocked, nowNano, steady) {
		t.Error("inside the steady blocked backstop the entry must stay")
	}
	if !tcpConnStateExpired(&blocked, nowNano, pressure) {
		t.Error("past the halved blocked backstop the entry must retire")
	}
}

func TestConnStateStale(t *testing.T) {
	cases := []struct {
		name          string
		lastSeenNs    uint64
		staleBeforeNs uint64
		stale         bool
	}{
		{"no threshold disables the check", 0, 0, false},
		{"never stamped counts as stale", 0, 100, true},
		{"seen before the threshold", 99, 100, true},
		{"seen at the threshold", 100, 100, false},
		{"seen after the threshold", 101, 100, false},
	}
	for _, tc := range cases {
		value := bpfConnState{LastSeenNs: tc.lastSeenNs}
		if got := connStateStale(&value, tc.staleBeforeNs); got != tc.stale {
			t.Errorf("%s: connStateStale = %v, want %v", tc.name, got, tc.stale)
		}
	}
}

// TestTCPConnStateStale pins the one exemption of reload stale retirement: a
// routed DIRECT verdict with a non-zero mark keeps its entry, because the
// kernel stamps the cached mark on every established packet of that flow and
// nothing else can. Mark 0 has a safe stateless fallback and is not exempt.
func TestTCPConnStateStale(t *testing.T) {
	const nowNano = int64(1) << 50
	forwarded := consts.OutboundUserDefinedMin
	// The reload requested stale retirement 30 minutes before nowNano.
	reloadBeforeNs := uint64(nowNano - int64(30*time.Minute))
	cases := []struct {
		name          string
		value         bpfConnState
		staleBeforeNs uint64
		stale         bool
	}{
		{"no threshold disables the check", tcpBackstopEntry(nowNano, time.Hour, 0, true, forwarded), 0, false},
		{"forwarded refreshed after the reload", tcpBackstopEntry(nowNano, 0, 0, true, forwarded), reloadBeforeNs, false},
		{"forwarded stale since the reload", tcpBackstopEntry(nowNano, time.Hour, 0, true, forwarded), reloadBeforeNs, true},
		{"blocked stale since the reload", tcpBackstopEntry(nowNano, time.Hour, 0, true, consts.OutboundBlock), reloadBeforeNs, true},
		{"direct marked refreshed after the reload", tcpBackstopEntryMark(nowNano, 0, 0, true, consts.OutboundDirect, 0x80), reloadBeforeNs, false},
		{"direct marked stale since the reload keeps its mark", tcpBackstopEntryMark(nowNano, time.Hour, 0, true, consts.OutboundDirect, 0x80), reloadBeforeNs, false},
		{"direct without mark stale since the reload", tcpBackstopEntryMark(nowNano, time.Hour, 0, true, consts.OutboundDirect, 0), reloadBeforeNs, true},
		{"routing-less entry stale since the reload", tcpBackstopEntry(nowNano, time.Hour, 0, false, consts.OutboundDirect), reloadBeforeNs, true},
	}
	for _, tc := range cases {
		if got := tcpConnStateStale(&tc.value, tc.staleBeforeNs); got != tc.stale {
			t.Errorf("%s: tcpConnStateStale = %v, want %v", tc.name, got, tc.stale)
		}
	}
}

// TestConnStateUsagePercent covers the number both the pressure state machine
// and the capacity warning are driven by: 90% of the default 65536 entries is
// the warning threshold.
func TestConnStateUsagePercent(t *testing.T) {
	cases := []struct {
		name string
		udp  mapCleanupStats
		tcp  mapCleanupStats
		want int
	}{
		{"unknown capacity", mapCleanupStats{entries: 10}, mapCleanupStats{entries: 5}, 0},
		{"one below the warning threshold", mapCleanupStats{entries: 58982, maxEntries: 65536}, mapCleanupStats{maxEntries: 65536}, 89},
		{"at the warning threshold", mapCleanupStats{entries: 58983, maxEntries: 65536}, mapCleanupStats{maxEntries: 65536}, 90},
		{"udp and tcp share one map", mapCleanupStats{entries: 30000, maxEntries: 65536}, mapCleanupStats{entries: 30000, maxEntries: 65536}, 91},
	}
	for _, tc := range cases {
		got := connStateUsagePercent(tc.udp, tc.tcp)
		if got != tc.want {
			t.Errorf("%s: connStateUsagePercent = %d, want %d", tc.name, got, tc.want)
		}
	}
	if low, high := connStateUsagePercent(cases[1].udp, cases[1].tcp), connStateUsagePercent(cases[2].udp, cases[2].tcp); low >= connStateJanitorUsageWarnPercent || high < connStateJanitorUsageWarnPercent {
		t.Errorf("the warning gate must open at %d entries, got low=%d high=%d", cases[2].udp.entries, low, high)
	}
}
