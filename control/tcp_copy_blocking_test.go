/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"weak"
)

// blockingChunk is one scripted delivery of scriptedSrc: after waiting for
// wait on the fake clock, up to len(p) bytes of data are returned.
type blockingChunk struct {
	data []byte
	wait time.Duration
}

// scriptedSrc replays chunks like a blocking source would deliver them and
// records the buffer size every Read was given.
type scriptedSrc struct {
	chunks []blockingChunk
	// eofErr ends the stream once the chunks ran out; io.EOF when nil.
	eofErr error
	// gate, when non-nil, is waited on before the stream ends.
	gate chan struct{}

	clock time.Time

	mu   sync.Mutex
	lens []int
}

// readSizes returns the buffer sizes of the reads so far; a relay running on
// another goroutine may keep reading.
func (s *scriptedSrc) readSizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lens)
}

func (s *scriptedSrc) Read(p []byte) (int, error) {
	s.mu.Lock()
	s.lens = append(s.lens, len(p))
	s.mu.Unlock()
	for len(s.chunks) > 0 {
		head := &s.chunks[0]
		if head.wait > 0 {
			s.clock = s.clock.Add(head.wait)
			head.wait = 0
		}
		n := copy(p, head.data)
		head.data = head.data[n:]
		if len(head.data) == 0 {
			s.chunks = s.chunks[1:]
		}
		if n > 0 {
			return n, nil
		}
	}
	if s.gate != nil {
		<-s.gate
		s.gate = nil
	}
	if s.eofErr != nil {
		return 0, s.eofErr
	}
	return 0, io.EOF
}

// useScriptedClock points relayNow at src until the test ends.
func useScriptedClock(t *testing.T, src *scriptedSrc) {
	t.Helper()
	orig := relayNow
	relayNow = func() time.Time { return src.clock }
	t.Cleanup(func() { relayNow = orig })
}

func chunk(n int) blockingChunk { return blockingChunk{data: bytes.Repeat([]byte{7}, n)} }

// TestRelayCopyBlockingBorrowsFullBufferAfterFullStageRead pins the size
// policy of a busy direction: the stage read that fills up borrows the
// full-size buffer, and reads that return without waiting keep it.
func TestRelayCopyBlockingBorrowsFullBufferAfterFullStageRead(t *testing.T) {
	src := &scriptedSrc{chunks: []blockingChunk{chunk(relayStageBufferSize), chunk(relayBlockingBufferSize), chunk(relayBlockingBufferSize)}}
	useScriptedClock(t, src)
	written, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(relayStageBufferSize + 2*relayBlockingBufferSize)
	if written != want {
		t.Fatalf("written=%d want=%d", written, want)
	}
	wantLens := []int{relayStageBufferSize, relayBlockingBufferSize, relayBlockingBufferSize, relayBlockingBufferSize}
	if !reflect.DeepEqual(src.readSizes(), wantLens) {
		t.Fatalf("read buffer sizes=%v want=%v", src.readSizes(), wantLens)
	}
}

// TestRelayCopyBlockingParksOnStageAfterQuietWait pins that a read which
// waited for a quiet peer returns the full-size buffer: the next reads go
// through the stage until one fills it up again.
func TestRelayCopyBlockingParksOnStageAfterQuietWait(t *testing.T) {
	quiet := chunk(relayBlockingBufferSize)
	quiet.wait = relayStageIdle
	src := &scriptedSrc{chunks: []blockingChunk{chunk(relayStageBufferSize), quiet, chunk(100)}}
	useScriptedClock(t, src)
	written, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(relayStageBufferSize + relayBlockingBufferSize + 100)
	if written != want {
		t.Fatalf("written=%d want=%d", written, want)
	}
	// The quiet read still had the full-size buffer; the reads after it park
	// on the stage, and the small record that follows never fills it.
	wantLens := []int{relayStageBufferSize, relayBlockingBufferSize, relayStageBufferSize, relayStageBufferSize}
	if !reflect.DeepEqual(src.readSizes(), wantLens) {
		t.Fatalf("read buffer sizes=%v want=%v", src.readSizes(), wantLens)
	}
}

// TestRelayCopyBlockingShortRecordsStayOnStage: records smaller than the
// stage never borrow the full-size buffer, which is the interactive case.
func TestRelayCopyBlockingShortRecordsStayOnStage(t *testing.T) {
	src := &scriptedSrc{chunks: []blockingChunk{chunk(1 << 10), chunk(2 << 10), chunk(10)}}
	useScriptedClock(t, src)
	written, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if written != 3<<10+10 {
		t.Fatalf("written=%d", written)
	}
	for i, size := range src.readSizes() {
		if size != relayStageBufferSize {
			t.Fatalf("read %d used buffer size %d, want the stage %d", i, size, relayStageBufferSize)
		}
	}
}

// TestRelayCopyBlockingBulkCostsOneExtraRead pins the cost side of the
// policy: a bulk transfer whose reads never wait pays exactly one extra
// read, the first stage read, and reads full-size otherwise.
func TestRelayCopyBlockingBulkCostsOneExtraRead(t *testing.T) {
	const records = 100
	src := &scriptedSrc{clock: time.Unix(0, 0)}
	for range records {
		src.chunks = append(src.chunks, chunk(relayBlockingBufferSize))
	}
	useScriptedClock(t, src)
	written, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(records) * relayBlockingBufferSize; written != want {
		t.Fatalf("written=%d want=%d", written, want)
	}
	// 1 stage read + records full-size reads (the first one takes the rest of
	// the first record) + 1 read that observes EOF.
	if len(src.readSizes()) != records+2 {
		t.Fatalf("reads=%d want=%d", len(src.readSizes()), records+2)
	}
	if src.readSizes()[0] != relayStageBufferSize {
		t.Fatalf("first read used buffer size %d, want the stage", src.readSizes()[0])
	}
	for i, size := range src.readSizes()[1:] {
		if size != relayBlockingBufferSize {
			t.Fatalf("read %d used buffer size %d, want %d", i+1, size, relayBlockingBufferSize)
		}
	}
}

// TestRelayCopyBlockingDeliversDataIntactly mixes record sizes, long and
// short waits, errors and EOF, and checks the bytes and the accounting.
func TestRelayCopyBlockingDeliversDataIntactly(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	for _, terminal := range []error{io.EOF, nil, errors.New("boom"), io.ErrUnexpectedEOF} {
		var payload []byte
		src := &scriptedSrc{clock: time.Unix(0, 0), eofErr: terminal}
		for range 64 {
			n := rng.IntN(70_000)
			buf := make([]byte, n)
			for i := range buf {
				buf[i] = byte(rng.Uint32())
			}
			payload = append(payload, buf...)
			src.chunks = append(src.chunks, blockingChunk{data: buf, wait: time.Duration(rng.Int64N(int64(2 * relayStageIdle)))})
		}
		useScriptedClock(t, src)
		var recorded int64
		var active int64
		dst := &bytes.Buffer{}
		written, err := relayCopyStream(context.Background(), dst, src, nil, func(n int64) { recorded += n }, func(n int64) { active += n })
		if !bytes.Equal(dst.Bytes(), payload) {
			t.Fatalf("terminal=%v: copied %d bytes that differ from the %d sent", terminal, dst.Len(), len(payload))
		}
		if written != int64(len(payload)) || recorded != written || active != written {
			t.Fatalf("terminal=%v: written=%d recorded=%d active=%d want=%d", terminal, written, recorded, active, len(payload))
		}
		switch {
		case terminal == nil || errors.Is(terminal, io.EOF):
			if err != nil {
				t.Fatalf("terminal=%v: err=%v", terminal, err)
			}
		case !errors.Is(err, terminal):
			t.Fatalf("terminal=%v: err=%v", terminal, err)
		}
	}
}

// TestRelayCopyBlockingIdleReleasesPooledBuffer pins that a direction parked
// on its stage keeps no reference to the pooled full-size buffer.
func TestRelayCopyBlockingIdleReleasesPooledBuffer(t *testing.T) {
	runtime.GC()
	runtime.GC()
	type tracked struct {
		ref   weak.Pointer[byte]
		other atomic.Bool
	}
	var got tracked
	orig := relayBlockingBufferPool.New
	relayBlockingBufferPool.New = func() any {
		b := make([]byte, relayBlockingBufferSize)
		if got.ref.Value() == nil && !got.other.Load() {
			got.ref = weak.Make(&b[0])
		} else {
			got.other.Store(true)
		}
		return &b
	}
	t.Cleanup(func() { relayBlockingBufferPool.New = orig })

	quiet := chunk(relayBlockingBufferSize)
	quiet.wait = relayStageIdle
	src := &scriptedSrc{chunks: []blockingChunk{chunk(relayStageBufferSize), quiet}, gate: make(chan struct{})}
	useScriptedClock(t, src)
	done := make(chan error, 1)
	go func() {
		_, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
		done <- err
	}()
	// The third read parks on the stage: it waits on the gate.
	deadline := time.Now().Add(5 * time.Second)
	for len(src.readSizes()) < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(src.readSizes()) < 3 {
		t.Fatalf("relay did not reach its parked read: buffer sizes=%v", src.readSizes())
	}
	if src.readSizes()[2] != relayStageBufferSize {
		t.Fatalf("parked read uses buffer size %d, want the stage %d", src.readSizes()[2], relayStageBufferSize)
	}
	if got.ref.Value() == nil {
		t.Fatal("relay did not borrow a tracked buffer")
	}
	runtime.GC()
	runtime.GC()
	if got.ref.Value() != nil {
		t.Fatal("idle relay still references the returned full-size buffer")
	}
	close(src.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// --- real TLS legs ---------------------------------------------------------

type tlsTestPair struct{ client, server *tls.Conn }

// newTLSTestPair returns a pair whose handshake happens on first use.
func newTLSTestPair(t testing.TB, serverConf *tls.Config) tlsTestPair {
	t.Helper()
	var ln net.Listener
	var err error
	for range 3 {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	rawClient, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rawServer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawClient.Close(); _ = rawServer.Close() })
	return tlsTestPair{
		client: tls.Client(rawClient, &tls.Config{InsecureSkipVerify: true}),
		server: tls.Server(rawServer, serverConf),
	}
}

func tlsTestConfig(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// countingReader records how often and how much its Read returned.
type countingReader struct {
	io.Reader
	reads atomic.Int64
	sizes []int
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.reads.Add(1)
	r.sizes = append(r.sizes, n)
	return n, err
}

// oddSizes lists the read sizes that are not full records.
func (r *countingReader) oddSizes() []int {
	var odd []int
	for _, n := range r.sizes {
		if n != tlsRecordSize {
			odd = append(odd, n)
		}
	}
	return odd
}

// sendTLSRecords writes total bytes as full-size records, in bursts of
// burst records separated by gap, then closes so the peer sees EOF. Records
// are written one Write each: a single large Write lets crypto/tls choose
// growing record sizes for the head of a stream, and the record count is
// tlsRecordSize is the payload of a full TLS 1.3 application-data record.
const tlsRecordSize = 16 << 10

// sendTLSRecords writes warmup bytes, then total bytes in bursts of burst
// records separated by gap, then closes so the peer sees EOF. crypto/tls
// ramps its record size up over roughly the first 100 KiB of a connection;
// the warmup carries that ramp so the measured stretch is full-size records.
func sendTLSRecords(server *tls.Conn, warmup, total, burst int, gap time.Duration) {
	record := make([]byte, tlsRecordSize)
	if _, err := server.Write(make([]byte, warmup)); err != nil {
		return
	}
	for sent := 0; sent < total; {
		for range burst {
			n := min(tlsRecordSize, total-sent)
			if _, err := server.Write(record[:n]); err != nil {
				return
			}
			sent += n
			if sent == total {
				break
			}
		}
		if sent < total {
			time.Sleep(gap)
		}
	}
	_ = server.Close()
}

// TestRelayCopyBlockingTLSBulkReadsOnePerRecord pins the cost on the source
// that takes this path in production: a TLS leg returns one record per Read,
// so the relay must read once per record, whether the records arrive
// back-to-back or in short bursts.
func TestRelayCopyBlockingTLSBulkReadsOnePerRecord(t *testing.T) {
	const warmup = 1 << 20
	const total = 8 << 20
	const records = total / tlsRecordSize
	for _, tc := range []struct {
		name  string
		burst int
		gap   time.Duration
	}{
		{name: "back-to-back", burst: records},
		{name: "paced", burst: 8, gap: 2 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := newTLSTestPair(t, tlsTestConfig(t))
			go sendTLSRecords(pair.server, warmup, total, tc.burst, tc.gap)
			if _, err := io.ReadFull(pair.client, make([]byte, warmup)); err != nil {
				t.Fatal(err)
			}
			src := &countingReader{Reader: pair.client}
			written, err := relayCopyStream(context.Background(), &fakeRelayDst{}, src, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if written != total {
				t.Fatalf("written=%d want=%d", written, total)
			}
			// The first record splits into the 4 KiB stage read and the rest;
			// then one read per record; then the read that observes EOF.
			if reads := src.reads.Load(); reads > records+2 {
				t.Fatalf("reads=%d for %d records: the blocking loop splits full-size records (sizes that are not one record: %v)", reads, records, src.oddSizes())
			}
		})
	}
}

func BenchmarkRelayCopyBlockingTLSBulk(b *testing.B) {
	const total = 16 << 20
	pair := newTLSTestPair(b, tlsTestConfig(b))
	go sendTLSRecords(pair.server, 0, b.N*total, b.N*total, 0)
	src := &countingReader{Reader: pair.client}
	b.SetBytes(total)
	b.ResetTimer()
	for range b.N {
		if _, err := relayCopyStream(context.Background(), io.Discard, src, nil, nil, nil); err != nil {
			b.Fatal(err)
		}
	}
}
