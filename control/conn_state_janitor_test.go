//go:build linux && !dae_stub_ebpf

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"io"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// Boundary test for the conn_state janitor: exercise the real scan/delete path
// against a real kernel map and check exactly which entries survive. The
// thresholds are read from the production constants so the test fails if a
// timeout or a branch changes meaning.
func TestConnStateJanitorBoundaries(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "conn_state_map",
		Type:       ebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(bpfTuplesKey{})),
		ValueSize:  uint32(unsafe.Sizeof(bpfConnState{})),
		MaxEntries: 64,
	})
	if err != nil {
		t.Skipf("cannot create conn_state_map: %v", err)
	}
	defer func() { _ = m.Close() }()

	cp := &ControlPlane{}
	log := logrus.New()
	log.SetOutput(io.Discard)
	cp.log = log
	cp.core = &controlPlaneCore{}
	cp.core.InjectBpf(&bpfObjects{ConnStateMap: m})
	cp.stop = make(chan struct{})

	// The janitor reads CLOCK_MONOTONIC, so the fabricated ages must share that
	// time base; wall-clock timestamps would make every age negative.
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatalf("CLOCK_MONOTONIC: %v", err)
	}
	now := ts.Nano()
	dnsPort := uint16(53)
	if binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&dnsPort))[:]) == 53 {
		dnsPort = binary.BigEndian.Uint16([]byte{0, 53})
	} else {
		dnsPort = binary.BigEndian.Uint16([]byte{53, 0})
	}

	udpKey := func(sport, dport uint16, last byte) bpfTuplesKey {
		var k bpfTuplesKey
		k.Sport, k.Dport, k.L4proto = sport, dport, unix.IPPROTO_UDP
		k.Sip.U6Addr8[15] = last
		k.Dip.U6Addr8[15] = 0x63
		return k
	}
	tcpKey := func(sport, dport uint16, last byte) bpfTuplesKey {
		var k bpfTuplesKey
		k.Sport, k.Dport, k.L4proto = sport, dport, unix.IPPROTO_TCP
		k.Sip.U6Addr8[15] = last
		k.Dip.U6Addr8[15] = 0x63
		return k
	}
	state := func(lastSeenNs uint64, st uint8, hasRouting uint8) bpfConnState {
		var v bpfConnState
		v.LastSeenNs = lastSeenNs
		v.State = st
		v.Meta.Data.HasRouting = hasRouting
		return v
	}

	normalTimeout := QuicNatTimeout.Nanoseconds()
	dnsTimeout := udpConnStateTimeoutDNS.Nanoseconds()
	closingTimeout := tcpConnStateTimeoutClosing.Nanoseconds()
	routinglessBackstop := tcpConnStateRoutinglessBackstop.Nanoseconds()
	blockedBackstop := tcpConnStateBlockedBackstop.Nanoseconds()
	unpinnedBackstop := tcpConnStateUnpinnedBackstop.Nanoseconds()
	directBackstop := tcpConnStateDirectBackstop.Nanoseconds()
	sec := time.Second.Nanoseconds()

	// A BLOCK verdict, and a forwarded verdict that no flow pins, are released
	// by nothing but the janitor. DIRECT with mark 0 has a behavior-neutral
	// stateless fallback and follows the unpinned backstop; DIRECT with a
	// non-zero mark is served from its entry alone and gets the long direct
	// backstop.
	blocked := state(uint64(now-blockedBackstop-sec), 0, 1)
	blocked.Meta.Data.Outbound = uint8(consts.OutboundBlock)
	blockedFresh := blocked
	blockedFresh.LastSeenNs = uint64(now - sec)
	forwardedOld := state(uint64(now-unpinnedBackstop-sec), 0, 1)
	forwardedOld.Meta.Data.Outbound = 2
	forwardedFresh := forwardedOld
	forwardedFresh.LastSeenNs = uint64(now - sec)
	directNoMarkOld := forwardedOld
	directNoMarkOld.Meta.Data.Outbound = uint8(consts.OutboundDirect)
	directOld := forwardedOld
	directOld.Meta.Data.Outbound = uint8(consts.OutboundDirect)
	directOld.Meta.Data.Mark = 0x80
	directMarkExpired := directOld
	directMarkExpired.LastSeenNs = uint64(now - directBackstop - sec)
	directMarkFresh := directOld
	directMarkFresh.LastSeenNs = uint64(now - sec)

	// A live flow is the pin, not an age: the entry below is past the
	// unpinned backstop and past the stale marker further down, and must
	// survive both.
	manager := NewSessionManager(t.Context())
	t.Cleanup(func() { _ = manager.Close() })
	if err := cp.AttachSessionManager(manager); err != nil {
		t.Fatalf("attach session manager: %v", err)
	}
	pinnedKey := tcpKey(2012, 443, 16)
	(&manager.pinnedShards[tuplesShardIndex(&pinnedKey)]).pin(pinnedKey)

	type entry struct {
		name  string
		key   bpfTuplesKey
		value bpfConnState
		want  bool // true = must survive
	}
	entries := []entry{
		{"udp fresh", udpKey(1001, 443, 1), state(uint64(now-normalTimeout/2), 0, 1), true},
		// A zero LastSeenNs was never stamped by the kernel and reads as
		// infinitely old, even when the host's uptime is short.
		{"udp zero last-seen", udpKey(1005, 443, 5), state(0, 0, 1), false},
		{"udp expired", udpKey(1002, 443, 2), state(uint64(now-normalTimeout-sec), 0, 1), false},
		{"udp dns fresh", udpKey(1003, dnsPort, 3), state(uint64(now-dnsTimeout/2), 0, 1), true},
		{"udp dns expired", udpKey(1004, dnsPort, 4), state(uint64(now-dnsTimeout-sec), 0, 1), false},
		{"tcp established with routing", tcpKey(2001, 443, 5), state(uint64(now-sec), 0, 1), true},
		{"tcp closing fresh", tcpKey(2002, 443, 6), state(uint64(now-closingTimeout/2), 1, 1), true},
		{"tcp closing expired", tcpKey(2003, 443, 7), state(uint64(now-closingTimeout-sec), 1, 1), false},
		{"tcp routingless fresh", tcpKey(2004, 443, 8), state(uint64(now-sec), 0, 0), true},
		{"tcp routingless expired", tcpKey(2005, 443, 9), state(uint64(now-routinglessBackstop-sec), 0, 0), false},
		// Zero LastSeenNs reads as infinitely old under every age rule. The
		// kernel stamps every entry it creates, so this only guards the age
		// arithmetic; a direct entry without a mark follows the unpinned rule
		// and is reclaimed like any other unpinned entry.
		{"tcp zero last-seen direct without mark", tcpKey(2006, 443, 10), state(0, 0, 1), false},
		{"tcp blocked fresh", tcpKey(2007, 443, 11), blockedFresh, true},
		{"tcp blocked expired", tcpKey(2008, 443, 12), blocked, false},
		{"tcp forwarded fresh", tcpKey(2009, 443, 13), forwardedFresh, true},
		{"tcp forwarded unpinned expired", tcpKey(2010, 443, 14), forwardedOld, false},
		{"tcp direct without mark expired", tcpKey(2013, 443, 16), directNoMarkOld, false},
		{"tcp direct marked still inside backstop", tcpKey(2011, 443, 15), directOld, true},
		{"tcp direct marked expired", tcpKey(2014, 443, 17), directMarkExpired, false},
		{"tcp direct marked fresh", tcpKey(2015, 443, 18), directMarkFresh, true},
		{"tcp forwarded expired but pinned", pinnedKey, forwardedOld, true},
	}
	for _, e := range entries {
		if err := m.Put(e.key, e.value); err != nil {
			t.Fatalf("put %s: %v", e.name, err)
		}
	}

	_, scratch := cp.maintenanceState()
	udpStats, tcpStats := cp.cleanupConnStateMapBeforeLocked(false, 0, scratch)
	t.Logf("janitor stats: udp=%+v tcp=%+v", udpStats, tcpStats)

	for _, e := range entries {
		var got bpfConnState
		err := m.Lookup(e.key, &got)
		exists := err == nil
		if exists != e.want {
			t.Errorf("%s: entry %s, want %s", e.name, map[bool]string{true: "survived", false: "deleted"}[exists], map[bool]string{true: "survived", false: "deleted"}[e.want])
		}
	}

	// The staleBeforeNs backstop must retire everything older than the marker,
	// including entries the age thresholds would keep.
	staleBefore := uint64(now - sec)
	staleKey := udpKey(3001, 443, 11)
	// Last seen before the marker but well inside the TTL: the stale-marker path
	// is the only reason this entry may be retired.
	if err := m.Put(staleKey, state(uint64(now-2*sec), 0, 1)); err != nil {
		t.Fatalf("put stale-marker entry: %v", err)
	}
	cp.cleanupConnStateMapBeforeLocked(false, staleBefore, scratch)
	if err := m.Lookup(staleKey, &bpfConnState{}); err == nil {
		t.Error("entry younger than the TTL but older than staleBeforeNs must be retired")
	}
	if err := m.Lookup(pinnedKey, &bpfConnState{}); err != nil {
		t.Errorf("a pinned entry must survive the stale marker too: %v", err)
	}

	// A routed DIRECT(mark) flow is served from its entry alone: without it
	// the kernel's established-packet fallback cannot restore the cached
	// mark. This entry is older than the marker and inside its direct backstop,
	// so it must survive anyway.
	var directState bpfConnState
	directKey := tcpKey(2011, 443, 15)
	if err := m.Lookup(directKey, &directState); err != nil {
		t.Errorf("a direct(mark) entry older than staleBeforeNs must keep its entry: %v", err)
	} else if directState.Meta.Data.Mark != 0x80 {
		t.Errorf("direct(mark) entry lost its mark: %#x", directState.Meta.Data.Mark)
	}

	// A stopped control plane must not touch the map at all.
	stopKey := udpKey(3002, 443, 12)
	if err := m.Put(stopKey, state(uint64(now-10*normalTimeout), 0, 1)); err != nil {
		t.Fatalf("put stop-path entry: %v", err)
	}
	close(cp.stop)
	cp.cleanupConnStateMapBeforeLocked(false, 0, scratch)
	if err := m.Lookup(stopKey, &bpfConnState{}); err != nil {
		t.Errorf("janitor must not modify the map after stop: %v", err)
	}
}
