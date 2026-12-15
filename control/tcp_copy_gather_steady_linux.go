//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"os"

	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
)

// Steady-state write gathering for wrapped (non-splice) relay legs.
//
// Wrapped transports (trojan/VMess over TLS) deliver one decrypted TLS
// record per Read (crypto/tls returns a single record), so the plain copy
// loop issues one Write per ~16 KiB record: measured ~80 write syscalls
// per MB on a trojan leg. This engine accumulates consecutive reads and
// flushes them with a single writev (relayGatherWriteTo) when either the
// batch bounds are hit or the source stops reporting data that is already
// at hand. Only data that has already arrived is batched, so an interactive
// flow whose records arrive one at a time still flushes per record and no
// latency is added by construction.
//
// A further read within a batch needs a plaintext guarantee, never a guess
// about ciphertext:
//
//   - A source with a readiness (see relayReadinessFor) reports its own
//     pending state, and a bare socket returns whatever it reports.
//   - A wrapped source counts only when its outermost conn implements
//     netproxy.ReadBufferer and vouches for the plaintext it holds
//     (relaySourceHasBufferedPlaintext). Bytes pending on the TCP socket
//     under a wrapper are deliberately ignored: they may be an incomplete
//     record, or a record that yields no plaintext at all (NewSessionTicket,
//     KeyUpdate). A Read issued on either consumes the record and then
//     waits for the next one while the batch already holds data the peer
//     may be waiting for. A wrapper that under-reports only loses batching.
//
// Socket state is probed only where it is a plaintext guarantee (the
// readiness of a bare TCP source) or sizes a Read that is issued anyway.
// The probe MUST NOT touch deadlines or issue speculative reads on wrapped
// streams: crypto/tls permanently poisons a connection whose record read
// fails with a non-temporary error, and an expired-deadline read landing
// mid-record does exactly that.
//
// A source without a readiness parks in Read, so its outer read takes the
// buffer policy of relayBurstReader: the stage while the peer is quiet, the
// full relayCopyBufferSize for the rest of a burst. Reads inside a batch use
// pooled full-size buffers that the flush returns.
//
// Enabled by default; set DAE_TCP_RELAY_WRITE_GATHER=0 to disable.

const (
	// relayGatherMaxSegments bounds the number of reads coalesced into one
	// writev; 8 x 16 KiB TLS records = 128 KiB per flush.
	relayGatherMaxSegments = 8
	// relayGatherMaxBytes bounds a batch by payload size even when records
	// are smaller than the TLS maximum.
	relayGatherMaxBytes = 128 << 10
)

// relayWriteGatherEnabled reports whether steady-state write gathering is
// enabled. Invalid values fall back to the default (enabled).
var relayWriteGatherEnabled = envOverrideBool("DAE_TCP_RELAY_WRITE_GATHER", true)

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

// relaySourceHasBufferedPlaintext reports whether a wrapped source vouches
// for plaintext it can return without waiting: its outermost conn, behind
// dae's own pass-through wrappers, implements netproxy.ReadBufferer. The
// generic netproxy.ReadBuffered walk is deliberately not used: below a
// framing layer the count describes that layer's stream position, a partial
// frame or ciphertext, not what the wrapped Read returns.
func relaySourceHasBufferedPlaintext(src netproxy.Conn) bool {
	for range relayConnChainMaxDepth {
		switch s := src.(type) {
		case nil:
			return false
		case *prefixedConn:
			src = s.Conn
		case *sniffing.ConnSniffer:
			src = s.Conn
		case netproxy.ReadBufferer:
			return s.ReadBuffered() > 0
		default:
			return false
		}
	}
	return false
}

// relaySteadyGatherCopy relays src to dst, batching consecutive reads into
// single vectored writes. ok is false when the feature is disabled; callers
// then fall back to relayCopyLoop.
func relaySteadyGatherCopy(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (written int64, err error, ok bool) {
	if !relayWriteGatherEnabled {
		return 0, nil, false
	}
	record = normalizeTrafficRecord(record)
	onActive = normalizeTrafficRecord(onActive)

	// gatherSeg pairs the full-length pooled buffer (pool entries must keep
	// their original capacity/length) with the truncated view handed to the
	// write path.
	type gatherSeg struct {
		bufPtr *[]byte
		view   []byte
	}
	segs := make([]gatherSeg, 0, relayGatherMaxSegments)
	views := make([][]byte, 0, relayGatherMaxSegments)
	total := 0
	// Drop both sets of references before the copy loop parks. Truncating
	// the slices alone leaves the buffers reachable through their arrays.
	releaseSegs := func() {
		clear(views)
		views = views[:0]
		for i := range segs {
			if segs[i].bufPtr != nil {
				relayCopyBufferPool.Put(segs[i].bufPtr)
			}
		}
		clear(segs)
		segs = segs[:0]
	}
	defer releaseSegs()

	flush := func() error {
		if len(segs) == 0 {
			return nil
		}
		for i := range segs {
			views = append(views, segs[i].view)
		}
		nw, werr := relayGatherWriteTo(dst, views)
		releaseSegs()
		total = 0
		written += int64(nw)
		if nw > 0 {
			record(int64(nw))
		}
		return werr
	}

	// A source with a readiness parks in wait and reads full-size buffers,
	// and bytes buffered in a dae wrapper count as pending through it. One
	// without parks in Read, so its outer read goes through the staged
	// relayBurstReader: the stage while the peer is quiet, the full
	// relayCopyBufferSize for the rest of a burst.
	ready := relayReadinessFor(src)
	var burst *relayBurstReader
	if ready == nil {
		burst = newRelayBurstReader(src)
		defer burst.release()
	}
	// Further reads within a batch need a plaintext guarantee (see the file
	// comment): the readiness of a bare source, or the outermost wrapped
	// source's own count.
	pending := func() bool { return relaySourceHasBufferedPlaintext(src) }
	if ready != nil {
		pending = ready.pending
	}

	for {
		// Check context cancellation. relayCore.run ensures ctx is never nil.
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr, true
		}

		// Nothing readable: wait for the source without a buffer, so an idle
		// direction pins none. The read after the wait does not block.
		if ready != nil && !ready.pending() {
			if werr := ready.wait(); werr != nil {
				return written, werr, true
			}
		}

		// bufPtr stays nil when the view aliases the burst reader's buffer,
		// which the reader keeps across reads; flush returns only the
		// buffers the batch borrowed itself.
		var bufPtr *[]byte
		var buf []byte
		var nr int
		var er error
		if burst != nil {
			buf, nr, er = burst.read()
		} else {
			bufPtr = relayCopyBufferPool.Get().(*[]byte)
			buf = *bufPtr
			nr, er = src.Read(buf)
		}
		if nr > 0 {
			segs = append(segs, gatherSeg{bufPtr: bufPtr, view: buf[:nr]})
			total += nr
			// Refresh activity per read, not per flush: a slow producer can
			// hold a batch open longer than the relay idle bound, and the
			// read itself is the traffic signal.
			onActive(int64(nr))
			// Gather further already-arrived reads while under the batch
			// bounds; a source without a pending signal ends the batch
			// here and flushes without waiting.
			innerErr := error(nil)
			for er == nil && total < relayGatherMaxBytes && len(segs) < relayGatherMaxSegments {
				if !pending() {
					break
				}
				pBufPtr := relayCopyBufferPool.Get().(*[]byte)
				pn, per := src.Read(*pBufPtr)
				if pn > 0 {
					segs = append(segs, gatherSeg{bufPtr: pBufPtr, view: (*pBufPtr)[:pn]})
					total += pn
					onActive(int64(pn))
					if per != nil {
						// Keep the data (a read may deliver bytes and its
						// terminal error together) and stop batching; the
						// error is reported after the flush instead of
						// relying on the next outer read to surface it.
						innerErr = per
						break
					}
					continue
				}
				relayCopyBufferPool.Put(pBufPtr)
				if per != nil && innerErr == nil {
					innerErr = per
				}
				break
			}
			if ferr := flush(); ferr != nil {
				return written, ferr, true
			}
			if innerErr != nil {
				if innerErr == io.EOF {
					return written, nil, true
				}
				return written, innerErr, true
			}
		} else if bufPtr != nil {
			relayCopyBufferPool.Put(bufPtr)
		}
		if er != nil {
			if er == io.EOF {
				return written, nil, true
			}
			return written, er, true
		}
	}
}
