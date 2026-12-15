/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/socks5"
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

// TestPacketReceiverFallbackCopiesSmallReplyOutOfGrownBuffer pins the memory
// bound after the fallback read buffer has grown: a small reply queued behind
// the sender must not pin the whole 64 KiB read buffer. Before the fix the
// handler observed a 64 KiB capacity for every queued reply.
func TestPacketReceiverFallbackCopiesSmallReplyOutOfGrownBuffer(t *testing.T) {
	conn := &shortBufferReadConn{sizes: make(chan int, 8), closed: make(chan struct{})}
	got := make(chan string, 1)
	caps := make(chan int, 1)
	log := logrus.New()
	log.SetOutput(io.Discard)
	ue := &UdpEndpoint{
		conn: conn,
		handler: func(_ *UdpEndpoint, p []byte, _ netip.AddrPort) error {
			caps <- cap(p)
			got <- string(p)
			return nil
		},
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
		t.Fatal("small reply after the dropped one was not delivered")
	}
	require.Less(t, <-caps, udpFallbackMaxReadSize/4,
		"a small reply must not pin the enlarged fallback read buffer")
	<-conn.sizes // initial small read
	<-conn.sizes // read after the short-buffer drop
	require.NoError(t, ue.Close())
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("fallback read loop did not stop")
	}
}

// socks5WireConn adapts a UDP socket to the fork packet conn interface the
// SOCKS5 relay expects: netip addresses on reads, string addresses on writes.
type socks5WireConn struct{ *net.UDPConn }

func (c socks5WireConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	return c.ReadFromUDPAddrPort(b)
}

func (c socks5WireConn) WriteTo(b []byte, addr string) (int, error) {
	return c.WriteToUDPAddrPort(b, netip.MustParseAddrPort(addr))
}

// TestPacketReceiverFallbackDeliversOversizedRepliesWhole runs the fallback
// read loop over a real SOCKS5 relay socket. A reply too large for the
// loop's first buffer is dropped by the transport, which consumes it; the
// loop must then read with a max-size buffer, so the next oversized reply
// arrives whole instead of cut to the transport's idea of a small buffer.
func TestPacketReceiverFallbackDeliversOversizedRepliesWhole(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	in, relay := open(), open()
	from := receiverTestFrom()
	first := bytes.Repeat([]byte{0x61}, 4096)
	second := bytes.Repeat([]byte{0x62}, 4096)
	packets := make(chan []byte, 4)
	pc := socks5.NewPktConn(socks5WireConn{in}, relay.LocalAddr().String(), from.String(), nil)
	ue := &UdpEndpoint{conn: pc, poolKey: UdpEndpointKey{Dst: from}, handler: func(_ *UdpEndpoint, p []byte, addr netip.AddrPort) error {
		if addr != from {
			t.Errorf("decoded address = %v, want %v", addr, from)
		}
		packets <- bytes.Clone(p)
		return nil
	}}
	require.False(t, ue.startTransportReceiver(), "the test needs the polling fallback")
	done := make(chan struct{})
	go func() { ue.startReadLoop(); close(done) }()
	t.Cleanup(func() { _ = ue.Close(); <-done })

	header := []byte{0, 0, 0, 1, 203, 0, 113, 7, 0x11, 0x94}
	addr := in.LocalAddr().(*net.UDPAddr)
	for _, p := range [][]byte{first, second, []byte("next")} {
		if _, err := relay.WriteToUDP(append(bytes.Clone(header), p...), addr); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want []byte, what string) {
		t.Helper()
		select {
		case got := <-packets:
			require.Equal(t, want, got, what)
		case <-time.After(2 * time.Second):
			t.Fatalf("no %s", what)
		}
	}
	// The first oversized reply is gone for good: the transport consumed it
	// before the loop enlarged its buffer. Everything after it is whole.
	expect(second, "second oversized reply, whole")
	expect([]byte("next"), "reply after the oversized ones")
}
