/*
 *  SPDX-License-Identifier: AGPL-3.0-only
 *  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

// udpHotPathConnStateOwner accepts conn_state pins without a kernel, so the
// tuples an endpoint tracks stay inside the endpoint under test.
type udpHotPathConnStateOwner struct{}

func (udpHotPathConnStateOwner) RetainUdpConnStateTuples([]bpfTuplesKey) {}

func (udpHotPathConnStateOwner) ReleaseUdpConnStateTuples([]bpfTuplesKey) error { return nil }

// minAllocsPerRun returns the lowest of rounds AllocsPerRun measurements of f.
// A garbage collection inside one measurement empties the sync.Pools the hot
// paths recycle from, and their refill allocations then land in that
// measurement alone.
func minAllocsPerRun(rounds, runs int, f func()) float64 {
	min := testing.AllocsPerRun(runs, f)
	for range rounds - 1 {
		if allocs := testing.AllocsPerRun(runs, f); allocs < min {
			min = allocs
		}
	}
	return min
}

// setupUdpHotPathEgress primes a full-cone endpoint whose next datagram takes
// the cached-endpoint path of handlePktOwned: the routing result is cached,
// hasSent is set, and the endpoint carries a conn-state owner exactly as a
// production endpoint does (the simulation pool leaves it nil, which would
// skip the per-datagram TrackUdpConnStateTuplePair body).
func setupUdpHotPathEgress(t testing.TB) (cp *ControlPlane, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	restore := setupQuicInitialRegressionTestState(t)
	t.Cleanup(restore)

	src = mustParseAddrPort("192.168.89.3:42687")
	dst = mustParseAddrPort("52.199.194.44:23002")
	payload = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	underlay := &udpReuseSimulationConn{
		reads:   make(chan scriptedPacketRead),
		closeCh: make(chan struct{}),
	}
	dialer, _ := newCountingProxyEndpointDialer("hysteria2", "proxy.example:443", underlay)
	cp = newUdpReuseSimulationControlPlane(newTestFixedOutboundGroup(dialer))
	routingResult := &bpfRoutingResult{Outbound: uint8(consts.OutboundUserDefinedMin)}
	if err := cp.handlePktWithPrefetch(payload, src, dst, routingResult,
		ClassifyUdpFlow(src, dst, payload), nil, UdpEndpointKey{}, false); err != nil {
		t.Fatalf("prime endpoint: %v", err)
	}
	ue, ok := DefaultUdpEndpointPool.Get(ClassifyUdpFlow(src, dst, payload).FullConeNatEndpointKey())
	if !ok {
		t.Fatal("no pooled endpoint after priming")
	}
	ue.UpdateCachedRoutingResult(dst, unix.IPPROTO_UDP, routingResult)
	ue.udpConnStateOwner = udpHotPathConnStateOwner{}
	ue.hasSent.Store(true)
	return cp, src, dst, payload
}

// TestUdpEgressCachedEndpointAllocationBudget pins the allocation budget of
// the cached-endpoint egress path, which every datagram of an established UDP
// flow takes. The three remaining allocations are the GetBoundRoutingResult
// copy, the dial target string required by netproxy.PacketConn.WriteTo, and
// the payload hand-off to the write batcher. Re-tracking an unchanged
// conn-state pair and the dial-time closure inputs must stay free.
func TestUdpEgressCachedEndpointAllocationBudget(t *testing.T) {
	cp, src, dst, payload := setupUdpHotPathEgress(t)

	run := func() { runCountedIngressTask(cp, src, dst, payload) }
	// The first task may still touch lazily built state; the budget is for
	// the steady state.
	run()
	if allocs := minAllocsPerRun(5, 100, run); allocs > 3 {
		t.Fatalf("cached-endpoint egress allocates %.0f times per datagram, want at most 3", allocs)
	}
}

// TestTrackUdpConnStateTuplePairSteadyPairAllocatesNothing locks the steady
// state of conn-state tracking: a flow's datagrams share one tuple pair, and
// re-tracking the pair already published must neither allocate nor publish a
// new snapshot. A moved pair is still published and still moves the pins.
func TestTrackUdpConnStateTuplePairSteadyPairAllocatesNothing(t *testing.T) {
	src := mustParseAddrPort("192.168.89.3:42687")
	dst := mustParseAddrPort("52.199.194.44:23002")
	moved := mustParseAddrPort("52.199.194.44:23003")
	ue := &UdpEndpoint{udpConnStateOwner: udpHotPathConnStateOwner{}}

	ue.TrackUdpConnStateTuplePair(src, dst)
	published := ue.udpConnStateLastPair.Load()
	if published == nil || published.src != src || published.dst != dst {
		t.Fatalf("first sighting did not publish the pair: %+v", published)
	}
	if len(ue.udpConnStateTuples) != 2 {
		t.Fatalf("tracked %d keys after the first sighting, want 2", len(ue.udpConnStateTuples))
	}

	allocs := testing.AllocsPerRun(200, func() { ue.TrackUdpConnStateTuplePair(src, dst) })
	if allocs != 0 {
		t.Fatalf("re-tracking the published pair allocated %.0f times, want 0", allocs)
	}
	if got := ue.udpConnStateLastPair.Load(); got != published {
		t.Fatal("re-tracking the published pair replaced the snapshot")
	}

	ue.TrackUdpConnStateTuplePair(src, moved)
	if got := ue.udpConnStateLastPair.Load(); got == nil || got.src != src || got.dst != moved {
		t.Fatalf("moved pair was not published: %+v", got)
	}
	// The reverse key of the old pair is superseded; the forward key and the
	// reverse key of the new pair remain.
	if len(ue.udpConnStateTuples) != 2 {
		t.Fatalf("tracked %d keys after the pair moved, want 2", len(ue.udpConnStateTuples))
	}
	forward := bpfTuplesKeyFromAddrPorts(src, moved, uint8(unix.IPPROTO_UDP))
	reverse := bpfTuplesKeyFromAddrPorts(moved, src, uint8(unix.IPPROTO_UDP))
	for _, key := range []bpfTuplesKey{forward, reverse} {
		if _, ok := ue.udpConnStateTuples[key]; !ok {
			t.Errorf("key %v of the moved pair is not tracked", key)
		}
	}
}

// TestEnqueueReceivedReplyOwnsThePacket covers the transport-owned reply
// hand-off: the queued reply carries the packet itself, consuming the reply
// releases the packet exactly once, and a closed queue hands ownership back
// the same way.
func TestEnqueueReceivedReplyOwnsThePacket(t *testing.T) {
	from := mustParseAddrPort("52.199.194.44:23002")
	data := []byte("upstream reply")
	ue := &UdpEndpoint{replyQueueCh: make(chan *udpEndpointReply, 1)}
	var released atomic.Int32
	release := func() { released.Add(1) }

	packet := netproxy.NewReceivedPacket(data, from, nil, release)
	if !ue.enqueueReceivedReply(packet) {
		t.Fatal("enqueue failed on an open queue")
	}
	reply := <-ue.replyQueueCh
	if reply.packet != packet {
		t.Fatal("queued reply does not carry the packet")
	}
	if reply.from != from || &reply.data[0] != &data[0] {
		t.Fatalf("queued reply payload or origin changed: from=%v data=%q", reply.from, reply.data)
	}
	recycleUdpEndpointReply(reply, false)
	if got := released.Load(); got != 1 {
		t.Fatalf("packet released %d times when its reply was consumed, want exactly 1", got)
	}

	ue.replyQueueMu.Lock()
	ue.replyQueueClosed = true
	ue.replyQueueMu.Unlock()
	orphan := netproxy.NewReceivedPacket(data, from, nil, release)
	if ue.enqueueReceivedReply(orphan) {
		t.Fatal("enqueue succeeded on a closed queue")
	}
	if got := released.Load(); got != 2 {
		t.Fatalf("packet released %d times after a rejected enqueue, want exactly 1 more", got)
	}
}

// TestEnqueueReceivedReplyAllocationBudget pins the cost of queueing a
// transport-owned reply to the packet itself: the pooled reply object is
// reused and no release closure is built per reply.
func TestEnqueueReceivedReplyAllocationBudget(t *testing.T) {
	from := mustParseAddrPort("52.199.194.44:23002")
	data := []byte("upstream reply")
	ue := &UdpEndpoint{replyQueueCh: make(chan *udpEndpointReply, 1)}

	// One reply per call. AllocsPerRun averages with integer division, so a
	// fractional cost floors out of a one-reply budget: under -race the
	// detector makes sync.Pool drop one Put in four, and the refill that
	// follows is such a cost. A whole extra allocation per reply, such as
	// the release method value this path used to build, does not floor out.
	oneReply := func() {
		packet := netproxy.NewReceivedPacket(data, from, nil, func() {})
		if !ue.enqueueReceivedReply(packet) {
			t.Fatal("enqueue failed on an open queue")
		}
		recycleUdpEndpointReply(<-ue.replyQueueCh, false)
	}
	oneReply()
	if allocs := minAllocsPerRun(5, 1000, oneReply); allocs > 1 {
		t.Fatalf("queueing a reply allocates %.0f times besides its packet, want 0", allocs-1)
	}
}
