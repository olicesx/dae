//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

// fakeRelaySrc is a scriptable netproxy.Conn source: queued reads are
// returned in order; when the queue is empty a Read waits for the test to
// queue more data or EOF. It does not unwrap to a TCP socket, so the
// gather engine's pending-data probe reports false and every record
// flushes individually. deadlineCalls counts Set*Deadline invocations so
// tests can assert the engine never arms deadlines on the source (a
// mid-record deadline error permanently poisons crypto/tls streams).
type fakeRelaySrc struct {
	mu            sync.Mutex
	reads         [][]byte
	eofNext       bool
	deadlineCalls int
}

func (s *fakeRelaySrc) queue(b ...[]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, b...)
}

func (s *fakeRelaySrc) markEOF() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eofNext = true
}

func (s *fakeRelaySrc) Read(b []byte) (int, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		if len(s.reads) > 0 {
			// Stream semantics: a read copies at most len(b) bytes and keeps
			// the rest queued, so a source whose records are larger than the
			// caller's buffer loses nothing.
			n := copy(b, s.reads[0])
			if n < len(s.reads[0]) {
				s.reads[0] = s.reads[0][n:]
			} else {
				s.reads = s.reads[1:]
			}
			s.mu.Unlock()
			return n, nil
		}
		if s.eofNext {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			return 0, errors.New("fake src: starved")
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func (s *fakeRelaySrc) Write(b []byte) (int, error) { return len(b), nil }
func (s *fakeRelaySrc) Close() error                { return nil }
func (s *fakeRelaySrc) SetDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadlineCalls++
	return nil
}
func (s *fakeRelaySrc) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadlineCalls++
	return nil
}
func (s *fakeRelaySrc) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadlineCalls++
	return nil
}

// fakeRelayDst captures writes (one call per gather flush on the coalesced
// fallback path) and can inject a write error.
type fakeRelayDst struct {
	mu     sync.Mutex
	writes []int
	data   bytes.Buffer
	werr   error
}

func (d *fakeRelayDst) Read(b []byte) (int, error) { return 0, io.EOF }
func (d *fakeRelayDst) Write(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.werr != nil {
		return 0, d.werr
	}
	d.writes = append(d.writes, len(b))
	return d.data.Write(b)
}
func (d *fakeRelayDst) Close() error                     { return nil }
func (d *fakeRelayDst) SetDeadline(time.Time) error      { return nil }
func (d *fakeRelayDst) SetReadDeadline(time.Time) error  { return nil }
func (d *fakeRelayDst) SetWriteDeadline(time.Time) error { return nil }

func withSteadyGather(t *testing.T, enabled bool) {
	t.Helper()
	prev := relayWriteGatherEnabled
	relayWriteGatherEnabled = enabled
	t.Cleanup(func() { relayWriteGatherEnabled = prev })
}

func rec(n int, tag byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = tag
	}
	return b
}

func TestRelaySteadyGatherDisabledFallsBack(t *testing.T) {
	withSteadyGather(t, false)
	_, _, ok := relaySteadyGatherCopy(context.Background(), &fakeRelayDst{}, &fakeRelaySrc{}, nil, nil)
	if ok {
		t.Fatal("expected ok=false when disabled")
	}
}

func TestRelaySteadyGatherDefaultEnabled(t *testing.T) {
	t.Setenv("DAE_TCP_RELAY_WRITE_GATHER", "")
	if !envOverrideBool("DAE_TCP_RELAY_WRITE_GATHER", true) {
		t.Fatal("expected default true when env unset")
	}
	t.Setenv("DAE_TCP_RELAY_WRITE_GATHER", "0")
	if envOverrideBool("DAE_TCP_RELAY_WRITE_GATHER", true) {
		t.Fatal("expected explicit 0 to disable")
	}
}

func TestRelaySteadyGatherInteractiveOneWritePerRecord(t *testing.T) {
	withSteadyGather(t, true)
	// Interactive shape: records arrive one at a time on a source that
	// does not unwrap to a TCP socket (no pending-data signal), so every
	// record flushes individually.
	src := &fakeRelaySrc{}
	dst := &fakeRelayDst{}
	go func() {
		for i := range 3 {
			time.Sleep(2 * time.Millisecond)
			src.queue(rec(1024, byte('a'+i)))
		}
		time.Sleep(2 * time.Millisecond)
		src.markEOF()
	}()
	written, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
	if !ok || err != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, err)
	}
	if written != 3*1024 {
		t.Fatalf("written=%d want %d", written, 3*1024)
	}
	if len(dst.writes) != 3 {
		t.Fatalf("writes=%v want 3 (one per record)", dst.writes)
	}
}

func TestRelaySteadyGatherTCPBulkBatchesFlushes(t *testing.T) {
	withSteadyGather(t, true)
	// Bulk shape over a real loopback TCP source: the kernel socket holds
	// unread bytes, so the pending-data probe keeps the gather loop reading
	// and the whole backlog flushes as one batch. Three 32 KiB reads (copy
	// buffer size) must coalesce into a single flush.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type accepted struct {
		conn net.Conn
		err  error
	}
	acc := make(chan accepted, 1)
	go func() {
		c, aerr := ln.Accept()
		acc <- accepted{c, aerr}
	}()
	src, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	peer := <-acc
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	defer func() { _ = peer.conn.Close() }()

	const total = 96 << 10
	// The entire payload must fit in the receive window before the first read.
	if err := src.(*net.TCPConn).SetReadBuffer(2 * total); err != nil {
		t.Fatal(err)
	}
	go func() {
		chunk := rec(16<<10, 'b')
		for sent := 0; sent < total; sent += len(chunk) {
			if _, werr := peer.conn.Write(chunk); werr != nil {
				return
			}
		}
		// Close the write side so the gather loop observes EOF after the
		// backlog drains.
		if tc, ok := peer.conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	// Wait until the whole payload is queued in the kernel socket instead of
	// assuming a fixed settle time. Under scheduler load the writer can still be
	// mid-write after a sleep, and a partially queued backlog legitimately
	// flushes more than once — which would blame the gather engine for the
	// test's own timing.
	raw, err := src.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	queueDeadline := time.Now().Add(5 * time.Second)
	for {
		pending := 0
		if err := raw.Control(func(fd uintptr) {
			pending, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
		}); err != nil {
			t.Fatal(err)
		}
		if pending >= total {
			break
		}
		if time.Now().After(queueDeadline) {
			t.Fatalf("the peer queued only %d of %d bytes in 5s; the single-flush assertion needs the full backlog", pending, total)
		}
		time.Sleep(time.Millisecond)
	}

	dst := &fakeRelayDst{}
	var flushes int
	written, cerr, ok := relaySteadyGatherCopy(context.Background(), dst, src,
		func(int64) { flushes++ }, nil)
	if !ok || cerr != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, cerr)
	}
	if want := int64(total); written != want {
		t.Fatalf("written=%d want %d", written, want)
	}
	if dst.data.Len() != total {
		t.Fatalf("delivered=%d want %d", dst.data.Len(), total)
	}
	if flushes != 1 {
		t.Fatalf("flushes=%d want 1 (single batched flush)", flushes)
	}
}

// TestRelaySteadyGatherNeverArmsSourceDeadlines is the regression canary
// for the wrapped-stream poisoning class: the gather engine must observe
// socket state (pending bytes) and must never arm read deadlines on the
// source, because an expired-deadline Read landing mid-record permanently
// breaks crypto/tls streams.
func TestRelaySteadyGatherNeverArmsSourceDeadlines(t *testing.T) {
	withSteadyGather(t, true)
	src := &fakeRelaySrc{}
	src.queue(rec(2048, 'x'), rec(4096, 'y'))
	src.markEOF()
	dst := &fakeRelayDst{}
	if _, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil); !ok || err != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, err)
	}
	if src.deadlineCalls != 0 {
		t.Fatalf("source deadline calls=%d, want 0", src.deadlineCalls)
	}
}

type finalGatherSource struct {
	fakeRelaySrc
	reads int
}

func (*finalGatherSource) ReadBuffered() int { return 1 }

func (s *finalGatherSource) Read(p []byte) (int, error) {
	s.reads++
	if s.reads > 1 {
		return 0, errors.New("unexpected read after EOF")
	}
	return copy(p, "final record"), io.EOF
}

func TestRelaySteadyGatherStopsAfterDataWithEOF(t *testing.T) {
	withSteadyGather(t, true)
	src := &finalGatherSource{}
	dst := &fakeRelayDst{}
	n, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
	if !ok || err != nil || n != int64(len("final record")) || dst.data.String() != "final record" || src.reads != 1 {
		t.Fatalf("ok=%v err=%v bytes=%d payload=%q reads=%d", ok, err, n, dst.data.String(), src.reads)
	}
}

func TestRelaySteadyGatherFlushesPendingOnEOF(t *testing.T) {
	withSteadyGather(t, true)
	// Two records queued, then EOF, on a non-unwrapping source: both are
	// delivered (one write each) before the copy returns nil.
	src := &fakeRelaySrc{}
	src.queue(rec(2048, 'x'), rec(4096, 'y'))
	src.markEOF()
	dst := &fakeRelayDst{}
	written, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
	if !ok || err != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, err)
	}
	if written != 2048+4096 {
		t.Fatalf("written=%d want %d", written, 2048+4096)
	}
	if len(dst.writes) != 2 {
		t.Fatalf("writes=%v want 2", dst.writes)
	}
}

func TestRelaySteadyGatherWriteErrorPropagates(t *testing.T) {
	withSteadyGather(t, true)
	src := &fakeRelaySrc{}
	src.queue(rec(512, 'z'))
	src.markEOF()
	dst := &fakeRelayDst{werr: errors.New("boom")}
	_, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
	if !ok || err == nil || err.Error() != "boom" {
		t.Fatalf("expected write error, got ok=%v err=%v", ok, err)
	}
}

func TestRelaySteadyGatherRecordCallbacks(t *testing.T) {
	withSteadyGather(t, true)
	src := &fakeRelaySrc{}
	src.queue(rec(100, 'p'), rec(200, 'q'))
	src.markEOF()
	dst := &fakeRelayDst{}
	var recorded, active int64
	_, err, ok := relaySteadyGatherCopy(context.Background(), dst, src,
		func(n int64) { recorded += n },
		func(n int64) { active += n })
	if !ok || err != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, err)
	}
	if recorded != 300 || active != 300 {
		t.Fatalf("recorded=%d active=%d want 300/300", recorded, active)
	}
}

// bufferedFakeSrc wraps fakeRelaySrc with a userspace-buffered signal: the
// fork capability reports bytes already queued, mimicking the bufio layer of
// a wrapped transport. The gather engine must batch through this signal
// without any TCP unwrap.
type bufferedFakeSrc struct {
	fakeRelaySrc
	hint int
}

func (s *bufferedFakeSrc) ReadBuffered() int { return s.hint }

func TestRelaySteadyGatherBatchesThroughBufferedSignal(t *testing.T) {
	withSteadyGather(t, true)
	src := &bufferedFakeSrc{hint: 16384}
	src.queue(rec(16384, 'u'), rec(16384, 'v'), rec(16384, 'w'), rec(16384, 'x'))
	src.markEOF()
	dst := &fakeRelayDst{}
	var flushes int
	written, err, ok := relaySteadyGatherCopy(context.Background(), dst, src,
		func(int64) { flushes++ }, nil)
	if !ok || err != nil {
		t.Fatalf("copy: ok=%v err=%v", ok, err)
	}
	if want := int64(4 * 16384); written != want {
		t.Fatalf("written=%d want %d", written, want)
	}
	if flushes != 1 {
		t.Fatalf("flushes=%d want 1 (userspace signal drives one batch)", flushes)
	}
}

// readSizeSrc records the buffer length handed to every Read so a test can
// pin which buffer a relay direction blocks on.
type readSizeSrc struct {
	fakeRelaySrc
	sizes chan int
}

func (s *readSizeSrc) Read(b []byte) (int, error) {
	select {
	case s.sizes <- len(b):
	default:
	}
	return s.fakeRelaySrc.Read(b)
}

func (s *fakeRelaySrc) hasQueued() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reads) > 0
}

// fakeReadiness is a readiness a test drives by hand: pending mirrors the
// source's queue and wait blocks until the test opens the gate.
type fakeReadiness struct {
	pending func() bool
	gate    chan struct{}
	entered chan struct{}
	waits   atomic.Int32
	err     error
}

func newFakeReadiness(src *fakeRelaySrc) *fakeReadiness {
	return &fakeReadiness{
		pending: func() bool { return src.hasQueued() },
		gate:    make(chan struct{}),
		entered: make(chan struct{}, 16),
	}
}

// readiness exposes the fake as the readiness the copy loops consume.
func (r *fakeReadiness) readiness() *relayReadiness {
	return &relayReadiness{pending: r.pending, wait: r.wait}
}

func (r *fakeReadiness) wait() error {
	r.waits.Add(1)
	r.entered <- struct{}{}
	<-r.gate
	return r.err
}

// withReadiness routes every relay source through ready for the test.
func withReadiness(t *testing.T, ready *relayReadiness) {
	t.Helper()
	previous := relayReadinessFor
	relayReadinessFor = func(any) *relayReadiness { return ready }
	t.Cleanup(func() { relayReadinessFor = previous })
}

func awaitWait(t *testing.T, ready *fakeReadiness) {
	t.Helper()
	select {
	case <-ready.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not park in wait")
	}
}

func awaitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not finish", what)
	}
}

// assertNoRead fails if the relay issued a read while it should be parked.
func assertNoRead(t *testing.T, sizes chan int) {
	t.Helper()
	select {
	case size := <-sizes:
		t.Fatalf("relay read (buffer %d) instead of parking in wait", size)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestRelayReadinessEligibility pins which sources may park without a buffer:
// only chains whose readable bytes are all visible to the pending probe.
// Anything that decrypts or frames in userspace must keep the plain blocking
// read, whatever capability interface it advertises.
func TestRelayReadinessEligibility(t *testing.T) {
	client, server := tcpPair(t)
	tcp := client.(*net.TCPConn)
	_ = server
	hintedPipe, _ := net.Pipe()
	defer func() { _ = hintedPipe.Close() }()
	hinted := &hintedRelaySrc{mockProxiedConn: &mockProxiedConn{Conn: hintedPipe}}
	cases := []struct {
		name string
		src  any
		want bool
	}{
		{"tcp socket", tcp, true},
		{"sniff prefix over tcp", &prefixedConn{Conn: tcp}, true},
		{"conn sniffer over tcp", sniffing.NewConnSniffer(tcp, time.Second), true},
		{"bufio over tcp", &bufioConn{Conn: tcp, reader: bufio.NewReader(nil)}, true},
		{"nil tcp socket", (*net.TCPConn)(nil), false},
		{"zero tcp socket", &net.TCPConn{}, false},
		{"tls", &tls.Conn{}, false},
		{"prefix over tls", &prefixedConn{Conn: &tls.Conn{}}, false},
		{"read-bufferer capability alone", hinted, false},
		{"prefix over read-bufferer", &prefixedConn{Conn: hinted}, false},
		{"bufio over read-bufferer", &bufioConn{Conn: hinted, reader: bufio.NewReader(nil)}, false},
	}
	for _, tc := range cases {
		if got := relayReadinessOf(tc.src) != nil; got != tc.want {
			t.Errorf("%s: readiness=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// hintedRelaySrc advertises the fork's userspace-buffer capability without
// being backed by a TCP socket, like a proxied protocol conn.
type hintedRelaySrc struct {
	*mockProxiedConn
}

func (s *hintedRelaySrc) ReadBuffered() int { return 0 }

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c, s
}

// TestRelayCopyLoopParksInWaitWithoutBuffer pins the per-idle-connection
// contract of the copy loop: with nothing readable it parks in wait and
// issues no read, and once data arrives every read is full-size.
func TestRelayCopyLoopParksInWaitWithoutBuffer(t *testing.T) {
	src := &readSizeSrc{fakeRelaySrc: fakeRelaySrc{}, sizes: make(chan int, 8)}
	ready := newFakeReadiness(&src.fakeRelaySrc)
	withReadiness(t, ready.readiness())
	dst := &fakeRelayDst{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = relayCopyLoop(context.Background(), dst, src, nil, nil)
	}()
	awaitWait(t, ready)
	assertNoRead(t, src.sizes)
	close(ready.gate)
	src.queue(rec(16384, 'a'), rec(16384, 'b'))
	src.markEOF()
	awaitDone(t, done, "copy loop")
	if dst.data.Len() != 32768 {
		t.Fatalf("delivered=%d want 32768", dst.data.Len())
	}
	reads := 0
	for {
		select {
		case size := <-src.sizes:
			reads++
			if size != relayCopyBufferSize {
				t.Fatalf("read buffer=%d, want %d", size, relayCopyBufferSize)
			}
			continue
		default:
		}
		break
	}
	// Two reads carry the data, a third returns EOF: all full-size.
	if reads != 3 {
		t.Fatalf("reads=%d, want 3 full-size reads", reads)
	}
}

// TestRelayCopyLoopPendingDataSkipsWait pins that already-arrived data is
// read straight away: the readiness costs nothing on an active direction,
// and only parks once nothing is readable any more.
func TestRelayCopyLoopPendingDataSkipsWait(t *testing.T) {
	src := &readSizeSrc{fakeRelaySrc: fakeRelaySrc{}, sizes: make(chan int, 8)}
	src.queue(rec(100, 'k'))
	src.markEOF()
	ready := newFakeReadiness(&src.fakeRelaySrc)
	withReadiness(t, ready.readiness())
	dst := &fakeRelayDst{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = relayCopyLoop(context.Background(), dst, src, nil, nil)
	}()
	awaitWait(t, ready)
	// The read that drained the data happened before the first wait.
	if dst.data.Len() != 100 || ready.waits.Load() != 1 {
		t.Fatalf("delivered=%d waits=%d, want 100 bytes read before the single wait", dst.data.Len(), ready.waits.Load())
	}
	close(ready.gate)
	awaitDone(t, done, "copy loop")
}

// TestRelayCopyLoopWaitErrorEndsCopy pins that the socket error ending a
// wait (close, deadline) ends the direction like a read error would.
func TestRelayCopyLoopWaitErrorEndsCopy(t *testing.T) {
	src := &readSizeSrc{fakeRelaySrc: fakeRelaySrc{}, sizes: make(chan int, 8)}
	ready := newFakeReadiness(&src.fakeRelaySrc)
	ready.err = errors.New("use of closed network connection")
	close(ready.gate)
	withReadiness(t, ready.readiness())
	_, err := relayCopyLoop(context.Background(), &fakeRelayDst{}, src, nil, nil)
	if err == nil || err.Error() != "use of closed network connection" {
		t.Fatalf("err=%v, want the wait error", err)
	}
	if len(src.sizes) != 0 {
		t.Fatalf("relay read %d time(s) after the wait failed", len(src.sizes))
	}
}

// TestRelaySteadyGatherParksInWaitWithoutBuffer pins the same contract for
// the steady gather engine: no read while parked, full-size reads and a
// single flush once a burst has arrived.
func TestRelaySteadyGatherParksInWaitWithoutBuffer(t *testing.T) {
	withSteadyGather(t, true)
	src := &readSizeSrc{fakeRelaySrc: fakeRelaySrc{}, sizes: make(chan int, 8)}
	ready := newFakeReadiness(&src.fakeRelaySrc)
	withReadiness(t, ready.readiness())
	dst := &fakeRelayDst{}
	var flushes atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = relaySteadyGatherCopy(context.Background(), dst, src, func(int64) { flushes.Add(1) }, nil)
	}()
	awaitWait(t, ready)
	assertNoRead(t, src.sizes)
	close(ready.gate)
	src.queue(rec(16384, 'a'), rec(16384, 'b'), rec(16384, 'c'))
	src.markEOF()
	awaitDone(t, done, "gather engine")
	if dst.data.Len() != 49152 {
		t.Fatalf("delivered=%d want 49152", dst.data.Len())
	}
	reads := 0
	for {
		select {
		case size := <-src.sizes:
			reads++
			if size != relayCopyBufferSize {
				t.Fatalf("read buffer=%d, want %d", size, relayCopyBufferSize)
			}
			continue
		default:
		}
		break
	}
	// Three reads carry the data, a fourth returns EOF: all full-size.
	if reads != 4 || flushes.Load() != 1 {
		t.Fatalf("reads=%d flushes=%d, want 4 full-size reads in 1 flush", reads, flushes.Load())
	}
}

// TestRelayIdleReleasesWriteBuffers pins that a relay direction which has
// written data and then gone idle keeps no reference to the copy buffers it
// returned to the pool: the steady gather engine through its segment and
// view slices, and the prefix path through the release closure. A stale
// reference pins a full 32 KiB buffer per idle direction.
func TestRelayIdleReleasesWriteBuffers(t *testing.T) {
	withSteadyGather(t, true)
	for _, path := range []string{"steady gather", "prefix"} {
		t.Run(path, func(t *testing.T) {
			input := &fakeRelaySrc{}
			var src netproxy.Conn = input
			copyRelay := relaySteadyGatherCopy
			if path == "prefix" {
				client, server := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
				src = &prefixedConn{Conn: client, prefix: []byte("test")}
				copyRelay = tryRelayGatherWrite
			} else {
				input.queue([]byte("test"))
			}
			ready := newFakeReadiness(input)
			ready.err = net.ErrClosed
			withReadiness(t, ready.readiness())

			// Drain pool entries left by other tests, then observe the new
			// backing array without keeping it alive ourselves.
			runtime.GC()
			runtime.GC()
			newBuffer := relayCopyBufferPool.New
			refs := make(chan weak.Pointer[byte], 1)
			relayCopyBufferPool.New = func() any {
				buf := newBuffer().(*[]byte)
				select {
				case refs <- weak.Make(&(*buf)[0]):
				default:
				}
				return buf
			}
			t.Cleanup(func() { relayCopyBufferPool.New = newBuffer })

			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _, _ = copyRelay(context.Background(), &fakeRelayDst{}, src, nil, nil)
			}()
			defer func() {
				close(ready.gate)
				awaitDone(t, done, "relay")
			}()
			awaitWait(t, ready)
			select {
			case ref := <-refs:
				// Evict the returned buffer from both generations of sync.Pool.
				runtime.GC()
				runtime.GC()
				if ref.Value() != nil {
					t.Fatal("idle relay still references the returned write buffer")
				}
			default:
				t.Fatal("relay did not borrow a tracked buffer")
			}
		})
	}
}

// TestRelayReadinessRealSocket drives the real readiness over a TCP pair:
// it parks on an idle socket, delivers what the peer sends, and ends with
// the socket error when the relay closes the connection underneath it.
func TestRelayReadinessRealSocket(t *testing.T) {
	client, server := tcpPair(t)
	ready := relayReadinessOf(client)
	if ready == nil {
		t.Fatal("a TCP socket must have a readiness")
	}
	if ready.pending() {
		t.Fatal("an idle socket must not report pending data")
	}
	dst := &fakeRelayDst{}
	done := make(chan error, 1)
	go func() {
		_, err := relayCopyLoop(context.Background(), dst, client, nil, nil)
		done <- err
	}()
	if _, err := server.Write(rec(40000, 'x')); err != nil {
		t.Fatal(err)
	}
	_ = server.(*net.TCPConn).CloseWrite()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("copy: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("copy did not finish after the peer half-closed")
	}
	if dst.data.Len() != 40000 {
		t.Fatalf("delivered=%d want 40000", dst.data.Len())
	}

	// Park on a fresh socket, then close it underneath the relay: the wait
	// must end with the socket error instead of hanging.
	client, server = tcpPair(t)
	_ = server
	done = make(chan error, 1)
	go func() {
		_, err := relayCopyLoop(context.Background(), &fakeRelayDst{}, client, nil, nil)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = client.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closing the parked socket must surface as an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the relay stayed parked after its socket was closed")
	}
}

// TestRelayReadinessWaitDoesNotAllocate pins that parking on a readable
// socket costs no allocation: the readiness is per direction and reused for
// every burst of a long-lived connection.
func TestRelayReadinessWaitDoesNotAllocate(t *testing.T) {
	client, server := tcpPair(t)
	ready := relayReadinessOf(client)
	if ready == nil {
		t.Fatal("a TCP socket must have a readiness")
	}
	if _, err := server.Write(rec(1, 'x')); err != nil {
		t.Fatal(err)
	}
	// Loopback delivery is asynchronous; wait until the kernel sees it.
	deadline := time.Now().Add(2 * time.Second)
	for !ready.pending() {
		if time.Now().After(deadline) {
			t.Fatal("the byte never became pending")
		}
		time.Sleep(time.Millisecond)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = ready.wait() }); allocs != 0 {
		t.Fatalf("wait allocates %.0f time(s) per call, want 0", allocs)
	}
}

// TestPrefixedConnCopyRelayRemainderDeliversLeftoverPrefix pins that the
// continuation drains a prefix the relay has not taken before it parks on
// the socket: the readiness only watches the socket.
func TestPrefixedConnCopyRelayRemainderDeliversLeftoverPrefix(t *testing.T) {
	client, server := tcpPair(t)
	src := &prefixedConn{Conn: client, prefix: rec(7, 'p')}
	if _, err := server.Write(rec(5000, 's')); err != nil {
		t.Fatal(err)
	}
	_ = server.(*net.TCPConn).CloseWrite()
	dst := &fakeRelayDst{}
	written, err := src.CopyRelayRemainder(context.Background(), dst, nil, nil)
	if err != nil || written != 5007 {
		t.Fatalf("written=%d err=%v", written, err)
	}
	want := append(rec(7, 'p'), rec(5000, 's')...)
	if !bytes.Equal(dst.data.Bytes(), want) {
		t.Fatalf("stream mismatch: head=%q", dst.data.Bytes()[:16])
	}
}

// TestRelayCopyStreamEOFWithData delivers data and EOF in the same read,
// which must surface as a clean end of stream after the data is written.
func TestRelayCopyStreamEOFWithData(t *testing.T) {
	src := &fakeRelaySrc{}
	src.queue(rec(100, 's'))
	src.markEOF()
	dst := &fakeRelayDst{}
	written, err := relayCopyStream(context.Background(), dst, src, nil, nil, nil)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if written != 100 || dst.data.Len() != 100 {
		t.Fatalf("written=%d delivered=%d want 100", written, dst.data.Len())
	}
}

// partialRecordConn forwards only the first split bytes of the next TLS
// record and holds the rest until release, so the record stays incomplete on
// the wire while some of its ciphertext is already readable.
type partialRecordConn struct {
	net.Conn
	mu    sync.Mutex
	split int
	tail  []byte
	// recordLen is the wire size of the last whole record, for the peer's
	// read cap below.
	recordLen int
}

func (c *partialRecordConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	split := c.split
	c.split = 0
	c.mu.Unlock()
	if split <= 0 || split >= len(p) {
		c.mu.Lock()
		c.recordLen = len(p)
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	c.tail = bytes.Clone(p[split:])
	c.mu.Unlock()
	if _, err := c.Conn.Write(p[:split]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// recordSize reports the wire size of the last whole record.
func (c *partialRecordConn) recordSize() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recordLen
}

// recordSizedReader caps every underlying read at one TLS record, so bytes
// of the next record that land in a later segment stay in the kernel socket
// until a further Read asks for them.
type recordSizedReader struct {
	net.Conn
	max int
}

func (r *recordSizedReader) Read(b []byte) (int, error) {
	return r.Conn.Read(b[:min(len(b), r.max)])
}

func (c *partialRecordConn) release() {
	c.mu.Lock()
	tail := c.tail
	c.tail = nil
	c.mu.Unlock()
	if len(tail) > 0 {
		_, _ = c.Conn.Write(tail)
	}
}

// underlyingTLSConn exposes the socket under a tls.Conn the way the fork's
// transports do, so the relay's observational unwrap reaches it.
type underlyingTLSConn struct {
	*tls.Conn
	tcp *net.TCPConn
}

func (c *underlyingTLSConn) UnderlyingConn() net.Conn { return c.tcp }

// notifyRelayDst hands each written payload to the test as it arrives.
type notifyRelayDst struct {
	fakeRelayDst
	writes chan []byte
}

func (d *notifyRelayDst) Write(b []byte) (int, error) {
	n, err := d.fakeRelayDst.Write(b)
	if err == nil {
		d.writes <- bytes.Clone(b)
	}
	return n, err
}

// waitPendingBytes blocks until conn reports at least n readable bytes.
func waitPendingBytes(t *testing.T, conn *net.TCPConn, n int) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		pending, ioctlErr := 0, error(nil)
		if err := raw.Control(func(fd uintptr) {
			pending, ioctlErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
		}); err != nil {
			t.Fatal(err)
		}
		if ioctlErr != nil {
			t.Fatal(ioctlErr)
		}
		if pending >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket holds %d bytes, want at least %d", pending, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRelaySteadyGatherFlushesRecordBeforePartialNext pins the liveness rule
// for wrapped sources: ciphertext pending on the socket is not a plaintext
// guarantee. A complete TLS record must be flushed while the next record is
// still incomplete on the wire; a Read issued on the partial record would
// hold the finished one until the peer sent more.
func TestRelaySteadyGatherFlushesRecordBeforePartialNext(t *testing.T) {
	withSteadyGather(t, true)
	clientTCP, serverTCP := tcpOffloadLoopbackConnPair(t)
	if err := clientTCP.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	wire := &partialRecordConn{Conn: serverTCP}
	server := tls.Server(wire, tlsTestConfig(t))
	recordReader := &recordSizedReader{Conn: clientTCP, max: 1 << 16}
	client := tls.Client(recordReader, &tls.Config{InsecureSkipVerify: true})
	handshake := make(chan error, 1)
	go func() { handshake <- client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	recordReader.max = wire.recordSize()
	wire.split = 1
	if _, err := server.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	waitPendingBytes(t, clientTCP, 1)

	src := &underlyingTLSConn{Conn: client, tcp: clientTCP}
	dst := &notifyRelayDst{writes: make(chan []byte, 4)}
	done := make(chan error, 1)
	go func() {
		_, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
		if !ok {
			err = errors.New("steady gather did not run")
		}
		done <- err
	}()
	select {
	case got := <-dst.writes:
		if string(got) != "first" {
			t.Fatalf("first flush = %q, want only the complete record", got)
		}
	case err := <-done:
		t.Fatalf("copy ended before the complete record was flushed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("complete record held while the next one stayed partial on the wire")
	}
	select {
	case got := <-dst.writes:
		t.Fatalf("wrote %q from a partial record", got)
	case err := <-done:
		t.Fatalf("copy ended with a partial record outstanding: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	wire.release()
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	close(dst.writes)
	var rest string
	for got := range dst.writes {
		rest += string(got)
	}
	if rest != "second" {
		t.Fatalf("wrote %q after the release, want %q", rest, "second")
	}
}

// netBufferedSrc is a hinted source that is also a net.Conn, so it can sit
// below dae's wrappers.
type netBufferedSrc struct{ *bufferedFakeSrc }

func (s *netBufferedSrc) LocalAddr() net.Addr  { return nil }
func (s *netBufferedSrc) RemoteAddr() net.Addr { return nil }

// delegatingSrc wraps a conn and only forwards UnderlyingConn, like a
// framing layer that does not vouch for its own plaintext.
type delegatingSrc struct{ net.Conn }

func (s *delegatingSrc) UnderlyingConn() net.Conn { return s.Conn }

// TestRelaySourceHasBufferedPlaintextAsksOutermostOnly pins that the batch
// signal of a wrapped source is its own, not a count reached by walking down
// through framing layers.
func TestRelaySourceHasBufferedPlaintextAsksOutermostOnly(t *testing.T) {
	inner := &netBufferedSrc{&bufferedFakeSrc{hint: 4096}}
	framed := &delegatingSrc{Conn: inner}
	if netproxy.ReadBuffered(framed) == 0 {
		t.Fatal("fixture: the generic walk should see the inner layer's count")
	}
	if relaySourceHasBufferedPlaintext(framed) {
		t.Fatal("trusted a count reported below a framing layer")
	}
	if !relaySourceHasBufferedPlaintext(inner) {
		t.Fatal("ignored the outermost source's own plaintext")
	}
	if !relaySourceHasBufferedPlaintext(&prefixedConn{Conn: inner}) {
		t.Fatal("dae's own pass-through wrapper hid the source's plaintext")
	}
	inner.hint = 0
	if relaySourceHasBufferedPlaintext(inner) {
		t.Fatal("counted an empty source as pending")
	}
}

// TestRelaySteadyGatherWrappedSourceParksOnStage pins the buffer policy of a
// wrapped source, whose outer read is the one that parks in Read: the stage
// while the peer is quiet, then the full-size blocking buffer for the rest
// of the burst, with one flush per read as before.
func TestRelaySteadyGatherWrappedSourceParksOnStage(t *testing.T) {
	withSteadyGather(t, true)
	src := &readSizeSrc{sizes: make(chan int, 16)}
	dst := &fakeRelayDst{}
	done := make(chan error, 1)
	go func() {
		_, err, ok := relaySteadyGatherCopy(context.Background(), dst, src, nil, nil)
		if !ok {
			err = errors.New("steady gather did not run")
		}
		done <- err
	}()
	select {
	case size := <-src.sizes:
		if size != relayStageBufferSize {
			t.Fatalf("parked read buffer = %d, want the %d-byte stage", size, relayStageBufferSize)
		}
	case err := <-done:
		t.Fatalf("copy ended while idle: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("no parked read")
	}
	src.queue(rec(relayStageBufferSize, 'a'), rec(relayBlockingBufferSize, 'b'), rec(100, 'c'))
	src.markEOF()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := relayStageBufferSize + relayBlockingBufferSize + 100
	if dst.data.Len() != want || len(dst.writes) != 3 {
		t.Fatalf("written=%d in %d writes, want %d in 3", dst.data.Len(), len(dst.writes), want)
	}
	for i := range 3 {
		select {
		case size := <-src.sizes:
			if size != relayBlockingBufferSize {
				t.Fatalf("read %d buffer = %d, want %d", i+2, size, relayBlockingBufferSize)
			}
		default:
			t.Fatalf("read %d missing", i+2)
		}
	}
	select {
	case size := <-src.sizes:
		t.Fatalf("extra read of %d bytes", size)
	default:
	}
}
