//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net"

	"github.com/daeuniverse/dae/component/sniffing"
	"golang.org/x/sys/unix"
)

// relayReadinessFor returns the readiness of a relay direction reading from
// src, or nil when the direction must keep the plain blocking read.
//
// It is granted only to sources whose readable bytes are all visible to
// pending: a TCP socket, optionally behind dae wrappers whose buffered bytes
// pending accounts for. A proxied conn (TLS, QUIC, protocol framing)
// decrypts whole records into userspace buffers that no pending-bytes query
// sees, so parking on socket readiness could wait while a record is already
// buffered; such sources get nil and keep the plain blocking read.
//
// Callers hand over a source whose prefix has already been taken (the relay
// copy engine does this first): wait only observes the socket, so bytes a
// wrapper still holds would not wake it.
var relayReadinessFor = relayReadinessOf

func relayReadinessOf(src any) *relayReadiness {
	switch s := src.(type) {
	case *net.TCPConn:
		if s == nil {
			return nil
		}
		return newTCPRelayReadiness(s)
	case *prefixedConn:
		if s == nil {
			return nil
		}
		// The relay takes the prefix before copying; what remains is the
		// wrapped conn.
		return relayReadinessOf(s.Conn)
	case *sniffing.ConnSniffer:
		if s == nil {
			return nil
		}
		inner := relayReadinessOf(s.Conn)
		if inner == nil {
			return nil
		}
		// ConnSniffer reads may still be served from sniff-buffered bytes or
		// a pending sniff-phase error before they pass through to the wrapped
		// socket. Count that state as pending and only delegate the wait to
		// the socket once the sniffer reports direct pass-through.
		return &relayReadiness{
			pending: func() bool { return !s.RelayPassThrough() || inner.pending() },
			wait:    inner.wait,
		}
	case *bufioConn:
		return bufioRelayReadiness(s)
	default:
		return nil
	}
}

// newTCPRelayReadiness parks on socket readability through the runtime
// netpoller, the same wait a blocking Read uses, and probes pending bytes
// with a purely observational ioctl: no deadline is armed and no speculative
// read is issued, so the stream cannot be poisoned.
func newTCPRelayReadiness(tcp *net.TCPConn) *relayReadiness {
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	// The poll set escapes with the callback that captures it, and both
	// are built once, so waiting itself allocates nothing.
	fds := []unix.PollFd{{Events: unix.POLLIN}}
	poll := func(fd uintptr) bool {
		fds[0].Fd = int32(fd)
		n, err := unix.Poll(fds, 0)
		return err != nil || n > 0
	}
	return &relayReadiness{
		pending: func() bool {
			n, err := tcpConnHasPendingReadData(tcp)
			return err == nil && n
		},
		wait: func() error {
			// RawConn.Read calls the callback at once and again after every
			// netpoller wake-up until it reports readiness; a closed or
			// timed-out socket ends the wait with its error.
			return raw.Read(poll)
		},
	}
}

// bufioRelayReadiness covers a bufioConn whose relay reads may be served from
// its bufio.Reader: buffered bytes count as pending, and the socket is only
// waited on once the reader is empty.
func bufioRelayReadiness(c *bufioConn) *relayReadiness {
	if c == nil {
		return nil
	}
	inner := relayReadinessOf(c.Conn)
	if inner == nil || c.reader == nil {
		return inner
	}
	reader := c.reader
	return &relayReadiness{
		pending: func() bool { return reader.Buffered() > 0 || inner.pending() },
		wait:    inner.wait,
	}
}
