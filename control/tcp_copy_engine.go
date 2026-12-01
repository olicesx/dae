/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"os"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
)

// relayCopyBufferSize must stay an integer multiple of the anytls
// maxFramePayloadSize (32768 in the pinned outbound fork): a whole read
// buffer handed to stream.Write then chunks into exactly N full frames.
// A non-multiple (e.g. 64 KiB over a 65535-byte frame budget) degrades
// every read into a full frame plus a one-byte tail frame. The fork's
// TestRelayBufferAlignment locks the property on its side; if the pin
// advances and that test breaks the build, retune this constant too.
const relayCopyBufferSize = 32 << 10

// relayStagedBufferSize is the buffer a relay direction blocks on. A relay
// holds its read buffer for as long as the direction is parked, so the buffer
// behind the blocking read is the per-idle-connection cost of a proxied
// connection: blocking on relayCopyBufferSize costs 2 x 32 KiB per idle
// connection, which dominates the resident footprint at connection counts in
// the thousands. A staged read keeps that at 2 x 4 KiB; the full-size buffer
// is still borrowed for every read the source can satisfy without blocking, so
// bulk throughput is unchanged.
const relayStagedBufferSize = 4 << 10

var (
	relayCopyBufferPool = sync.Pool{
		New: func() any {
			b := make([]byte, relayCopyBufferSize)
			return &b
		},
	}
	relayStagedBufferPool = sync.Pool{
		New: func() any {
			b := make([]byte, relayStagedBufferSize)
			return &b
		},
	}
	// relayStagedBufferEnabled gates the staged read path. Set
	// DAE_TCP_RELAY_STAGE_BUFFER=0 to block on the full copy buffer instead.
	relayStagedBufferEnabled = envOverrideBool("DAE_TCP_RELAY_STAGE_BUFFER", true)
)

// envOverrideBool applies an optional process-level boolean override for
// experimental toggles that are not exposed through the config grammar.
func envOverrideBool(name string, def bool) bool {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	switch raw {
	case "1", "true", "TRUE", "True":
		return true
	case "0", "false", "FALSE", "False":
		return false
	default:
		logrus.StandardLogger().Warnf("invalid %s=%q, using default %v", name, raw, def)
		return def
	}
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

// relayCopyLoop relays src to dst until EOF or a terminal error. The loop owns
// its buffers: it parks on the staging buffer and borrows the full-size copy
// buffer only for data the source can already satisfy (see
// relayStagedBufferSize). Sources without a pending-data signal keep a
// full-size blocking read: for them a staged read would also chunk bulk
// traffic down to the staging size, paying copies and write syscalls for no
// memory to gain.
func relayCopyLoop(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (written int64, err error) {
	record = normalizeTrafficRecord(record)
	onActive = normalizeTrafficRecord(onActive)

	if !(relayStagedBufferEnabled && relaySourceReportsPending(src)) {
		bufPtr := relayCopyBufferPool.Get().(*[]byte)
		defer relayCopyBufferPool.Put(bufPtr)
		buf := *bufPtr
		for {
			// Check context cancellation. relayCore.run ensures ctx is never nil.
			if cerr := ctx.Err(); cerr != nil {
				return written, cerr
			}

			nr, er := src.Read(buf)
			if nr > 0 {
				nw, ew := dst.Write(buf[:nr])
				written += int64(nw)
				if nw > 0 {
					record(int64(nw))
					onActive(int64(nw))
				}
				if ew != nil {
					return written, ew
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
		}
	}

	stagePtr := relayStagedBufferPool.Get().(*[]byte)
	defer relayStagedBufferPool.Put(stagePtr)
	stage := *stagePtr
	for {
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr
		}

		nr, er := src.Read(stage)
		if nr > 0 {
			nw, ew := dst.Write(stage[:nr])
			written += int64(nw)
			if nw > 0 {
				record(int64(nw))
				onActive(int64(nw))
			}
			if ew != nil {
				return written, ew
			}
			if nw < nr {
				return written, io.ErrShortWrite
			}
			// The burst continues with data that has already arrived: borrow
			// the full-size buffer for exactly that drain and return it before
			// the loop parks again on the staging buffer.
			if relayCopyHasMoreBuffered(src) {
				bufPtr := relayCopyBufferPool.Get().(*[]byte)
				buf := *bufPtr
				n, e := relayCopyDrainBuffered(ctx, dst, src, buf, record, onActive)
				relayCopyBufferPool.Put(bufPtr)
				written += n
				if e != nil {
					if e == io.EOF {
						return written, nil
					}
					return written, e
				}
			}
		}
		if er != nil {
			if er == io.EOF {
				return written, nil
			}
			return written, er
		}
	}
}

// relayCopyDrainBuffered copies the part of a burst that the source can
// already satisfy, so the caller never parks while holding the full-size copy
// buffer. record and onActive must be non-nil.
func relayCopyDrainBuffered(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, buf []byte, record func(int64), onActive func(int64)) (written int64, err error) {
	for relayCopyHasMoreBuffered(src) {
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr
		}
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			written += int64(nw)
			if nw > 0 {
				record(int64(nw))
				onActive(int64(nw))
			}
			if ew != nil {
				return written, ew
			}
			if nw < nr {
				return written, io.ErrShortWrite
			}
		} else if er == nil {
			return written, nil
		}
		if er != nil {
			return written, er
		}
	}
	return written, nil
}

// relayCopyDirect copies from src to dst using the provided buf. ctx carries
// the owning relay's cancellation so continuation slow paths observe it like
// relayCopyLoop does instead of relying solely on socket close.
// buf must be non-empty and is typically obtained from relayCopyBufferPool.
func relayCopyDirect(ctx context.Context, dst io.Writer, src io.Reader, buf []byte, record func(int64), onActive func(int64)) (written int64, err error) {
	record = normalizeTrafficRecord(record)
	onActive = normalizeTrafficRecord(onActive)
	for {
		// relayCore.run guarantees a non-nil ctx at the interface boundary;
		// tolerate nil defensively for direct callers.
		if ctx != nil {
			if cerr := ctx.Err(); cerr != nil {
				return written, cerr
			}
		}
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			written += int64(nw)
			if nw > 0 {
				record(int64(nw))
				onActive(int64(nw))
			}
			if ew != nil {
				return written, ew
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
	}
}
