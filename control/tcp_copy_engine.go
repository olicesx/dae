/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// relayCopyBufferSize must stay an integer multiple of the anytls
// maxFramePayloadSize (32768 in the pinned outbound fork): a whole read
// buffer handed to stream.Write then chunks into exactly N full frames.
// A non-multiple (e.g. 64 KiB over a 65535-byte frame budget) degrades
// every read into a full frame plus a one-byte tail frame. The fork's
// TestRelayBufferAlignment locks the property on its side; if the pin
// advances and that test breaks the build, retune this constant too.
const relayCopyBufferSize = 32 << 10

var relayCopyBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, relayCopyBufferSize)
		return &b
	},
}

// relayBlockingBufferSize is the read buffer of a relay direction that has to
// block in Read, that is a source without a readiness (see relayReadinessFor).
// Such a source returns one decryption unit per Read whatever the buffer
// size: a TLS record, a VMess chunk or a Shadowsocks chunk is at most 16 KiB.
// Half of relayCopyBufferSize therefore reads the same number of times while
// halving what an idle direction pins. The readiness and gather paths keep
// relayCopyBufferSize, which must stay a multiple of the anytls frame payload.
const relayBlockingBufferSize = 16 << 10

// A blocking direction parks on a relayStageBufferSize stage while its peer
// is quiet. relayStageIdle is how long a read must have waited for the peer
// to count as quiet: after such a wait the direction returns the full-size
// buffer and reads into the stage again, and the first stage read that fills
// up borrows the full-size buffer back for the rest of the burst. One extra
// read per quiet wake-up is the whole cost; a bulk transfer never pays it,
// because its reads return without waiting.
const (
	relayStageBufferSize = 4 << 10
	relayStageIdle       = 200 * time.Millisecond
)

var relayBlockingBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, relayBlockingBufferSize)
		return &b
	},
}

// relayNow is the clock of relayCopyBlocking; tests replace it.
var relayNow = time.Now

// relayReadiness lets a relay direction park without holding a copy buffer.
//
// A copy loop that blocks in Read has to keep the buffer it handed to that
// Read, so an idle direction pins its read buffer for as long as the
// connection lives. With a readiness the loop instead parks in wait, which
// holds no buffer, and borrows the full-size buffer only for reads that are
// known not to block. Reads stay full-size, so an active transfer behaves
// exactly as before.
type relayReadiness struct {
	// pending reports whether a Read on the source returns without
	// blocking. It must be complete: false means no byte is readable at
	// all, otherwise the loop would park in wait while data is waiting.
	pending func() bool
	// wait blocks until the source's socket is readable and reports the
	// socket error (including close and deadline) that ended the wait.
	wait func() error
}

func noopTrafficRecord(int64) {}

func normalizeTrafficRecord(record func(int64)) func(int64) {
	if record == nil {
		return noopTrafficRecord
	}
	return record
}

// relayCopyEngine defines the pluggable data plane used by relayCore.
// Implementations can optimize copy strategy without changing relay semantics.
type relayCopyEngine interface {
	Copy(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (int64, error)
}

type defaultRelayCopyEngine struct{}

func (defaultRelayCopyEngine) Copy(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (int64, error) {
	// First, handle any prefix via gather-write path.
	// This ensures FTP/server-first flows use stable copy loops for continuation.
	if n, err, ok := tryRelayGatherWrite(ctx, dst, src, record, onActive); ok {
		return n, err
	}
	// Fast path for unwrapped TCP pairs: use splice(2) on Linux.
	// Only enabled when both ends resolve to concrete *net.TCPConn without wrappers.
	// This preserves performance for pure TCP-to-TCP relay while keeping FTP safe.
	if shouldUseRelayFastPath(dst, src) {
		return relayFastCopy(ctx, dst, src, record, onActive)
	}
	// Steady-state write gathering for wrapped legs batches consecutive
	// reads into single writev flushes (default-on; disable via env).
	if n, err, ok := relaySteadyGatherCopy(ctx, dst, src, record, onActive); ok {
		return n, err
	}
	// Slow path: will call Read() on wrapped connections
	return relayCopyLoop(ctx, dst, src, record, onActive)
}

// relayCopyLoop relays src to dst until EOF or a terminal error.
func relayCopyLoop(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (int64, error) {
	return relayCopyStream(ctx, dst, src, relayReadinessFor(src), record, onActive)
}

// relayCopyStream copies src into dst with one Write per Read until EOF or a
// terminal error, and keeps a copy buffer checked out only for the duration
// of a read/write cycle.
//
// ready, when non-nil, lets the loop park without a buffer: as long as the
// source reports pending data the loop reads straight on, and only when
// nothing is readable does it wait on the source before borrowing the buffer.
// Without a readiness the source may hold unread bytes in a userspace buffer
// (see relayReadinessFor), so only a Read can tell; that loop is
// relayCopyBlocking.
func relayCopyStream(ctx context.Context, dst io.Writer, src io.Reader, ready *relayReadiness, record func(int64), onActive func(int64)) (written int64, err error) {
	record = normalizeTrafficRecord(record)
	onActive = normalizeTrafficRecord(onActive)
	if ready == nil {
		return relayCopyBlocking(ctx, dst, src, record, onActive)
	}
	for {
		// Check context cancellation. relayCore.run ensures ctx is never nil.
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr
		}
		if ready != nil && !ready.pending() {
			if werr := ready.wait(); werr != nil {
				return written, werr
			}
		}
		n, rerr := relayCopyOnce(dst, src, record, onActive)
		written += n
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

// relayCopyBlocking copies src into dst with one Write per Read until EOF or
// a terminal error. It starts on the stage buffer, borrows a full-size buffer
// once a read fills the stage, and returns it after a read that waited for a
// quiet peer, so an idle direction pins relayStageBufferSize rather than a
// full read buffer. record and onActive must be non-nil.
func relayCopyBlocking(ctx context.Context, dst io.Writer, src io.Reader, record func(int64), onActive func(int64)) (written int64, err error) {
	stage := make([]byte, relayStageBufferSize)
	var fullPtr *[]byte
	release := func() {
		if fullPtr != nil {
			relayBlockingBufferPool.Put(fullPtr)
			fullPtr = nil
		}
	}
	defer release()
	for {
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr
		}
		buf := stage
		var nr int
		var er error
		var parkOnStage bool
		if fullPtr == nil {
			nr, er = src.Read(buf)
		} else {
			buf = *fullPtr
			start := relayNow()
			nr, er = src.Read(buf)
			parkOnStage = relayNow().Sub(start) >= relayStageIdle
		}
		if nr > 0 {
			nw, werr := relayWriteOnce(dst, buf[:nr], record, onActive)
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if nw < nr {
				return written, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return written, nil
			}
			return written, er
		}
		switch {
		case fullPtr != nil:
			if parkOnStage {
				release()
			}
		case nr == len(stage):
			fullPtr = relayBlockingBufferPool.Get().(*[]byte)
		}
	}
}

// relayCopyOnce performs one full-size read/write cycle and returns the
// buffer before it returns.
func relayCopyOnce(dst io.Writer, src io.Reader, record func(int64), onActive func(int64)) (written int64, err error) {
	bufPtr := relayCopyBufferPool.Get().(*[]byte)
	defer relayCopyBufferPool.Put(bufPtr)
	nr, er := src.Read(*bufPtr)
	if nr > 0 {
		nw, werr := relayWriteOnce(dst, (*bufPtr)[:nr], record, onActive)
		written = int64(nw)
		if werr != nil {
			return written, werr
		}
		if nw < nr {
			return written, io.ErrShortWrite
		}
	}
	return written, er
}

// relayWriteOnce writes p and accounts it. record and onActive must be
// non-nil.
func relayWriteOnce(dst io.Writer, p []byte, record func(int64), onActive func(int64)) (int, error) {
	nw, err := dst.Write(p)
	if nw > 0 {
		record(int64(nw))
		onActive(int64(nw))
	}
	return nw, err
}
