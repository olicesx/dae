/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// shortBufferReadConn stands in for a polling transport that drains a
// datagram larger than the caller's buffer and reports it as a typed drop:
// the first read gets the drop, a read with a max-size buffer gets a reply,
// and later reads wait for close.
type shortBufferReadConn struct {
	receiverConn
	sizes     chan int
	closed    chan struct{}
	closeOnce sync.Once
	replied   bool
}

func (c *shortBufferReadConn) RegisterPacketReceiver(netproxy.PacketReceiveHandler) (func(), bool) {
	return nil, false
}

func (c *shortBufferReadConn) ReadFrom(buf []byte) (int, netip.AddrPort, error) {
	c.sizes <- len(buf)
	switch {
	case len(buf) < udpFallbackMaxReadSize:
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrShortBuffer)
	case !c.closedNow() && !c.replied:
		c.replied = true
		return copy(buf, "reply"), receiverTestFrom(), nil
	}
	<-c.closed
	return 0, netip.AddrPort{}, net.ErrClosed
}

func (c *shortBufferReadConn) closedNow() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *shortBufferReadConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.receiverConn.Close()
}

// TestPacketReceiverFallbackEnlargesBufferAfterShortBufferDrop pins that a
// polling endpoint survives a typed short-buffer drop, keeps its session, and
// reads the following datagrams with a max-size buffer.
func TestPacketReceiverFallbackEnlargesBufferAfterShortBufferDrop(t *testing.T) {
	conn := &shortBufferReadConn{sizes: make(chan int, 8), closed: make(chan struct{})}
	got := make(chan string, 1)
	log := logrus.New()
	log.SetOutput(io.Discard)
	ue := &UdpEndpoint{
		conn:    conn,
		handler: func(_ *UdpEndpoint, p []byte, _ netip.AddrPort) error { got <- string(p); return nil },
		poolKey: UdpEndpointKey{Dst: receiverTestFrom()},
		log:     log,
	}
	require.False(t, ue.startTransportReceiver(), "registration must fall back to ReadFrom")
	readDone := make(chan struct{})
	go func() {
		ue.startReadLoop()
		close(readDone)
	}()
	select {
	case p := <-got:
		require.Equal(t, "reply", p)
	case <-time.After(2 * time.Second):
		t.Fatal("datagram after the dropped one was not delivered")
	}
	sizes := []int{<-conn.sizes, <-conn.sizes}
	require.Less(t, sizes[0], udpFallbackMaxReadSize, "first read must start with the small buffer")
	require.GreaterOrEqual(t, sizes[1], udpFallbackMaxReadSize, "read after the drop must use a max-size buffer")
	require.GreaterOrEqual(t, <-conn.sizes, udpFallbackMaxReadSize, "the grown buffer must be kept after a delivered datagram")
	require.NoError(t, ue.Close())
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("fallback read loop did not stop")
	}
}
