//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/sniffing"
)

// TestRelayAfterSniffTimeoutCopiesRealData reproduces the audit probe: a
// sniff-phase deadline must not leave the ConnSniffer replaying that timeout
// once control continues to relay on the same connection.
func TestRelayAfterSniffTimeoutCopiesRealData(t *testing.T) {
	client, server := tcpPair(t)
	sniffer := sniffing.NewConnSniffer(server, 100*time.Millisecond)
	defer func() { _ = sniffer.Close() }()

	prefix := []byte("GET / HTTP/1.1\r\nHost: ")
	rest := []byte("example.com\r\n\r\n")
	if _, err := client.Write(prefix); err != nil {
		t.Fatal(err)
	}

	_, _, err := sniffer.SniffTcp()
	if err == nil {
		t.Fatal("sniff unexpectedly succeeded")
	}
	if !sniffing.IsSniffingError(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("sniff err = %v, want a sniff deadline error", err)
	}

	// The relay drains the already-sniffed prefix before parking on the
	// wrapped socket, as tryRelayGatherWrite does.
	if got := sniffer.TakeRelayPrefix(); !bytes.Equal(got, prefix) {
		t.Fatalf("TakeRelayPrefix() = %q, want %q", got, prefix)
	}
	dst := &fakeRelayDst{}
	done := make(chan error, 1)
	go func() {
		_, err := relayCopyLoop(context.Background(), dst, sniffer, nil, nil)
		done <- err
	}()

	if _, err := client.Write(rest); err != nil {
		t.Fatal(err)
	}
	_ = client.(*net.TCPConn).CloseWrite()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("relay copy error = %v, want no sniff-timeout replay", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay copy did not finish after real data arrived")
	}
	if got := dst.data.Bytes(); !bytes.Equal(got, rest) {
		t.Fatalf("relay copied %q, want the post-sniff stream %q", got, rest)
	}
}

// TestRelayReadinessConnSnifferIsConservative pins that the relay never parks
// on the wrapped socket while the sniffer still owns sniff-phase state or
// buffered bytes, and delegates only once reads are pure pass-through.
func TestRelayReadinessConnSnifferIsConservative(t *testing.T) {
	t.Run("buffered sniff success", func(t *testing.T) {
		client, server := tcpPair(t)
		sniffer := sniffing.NewConnSniffer(server, time.Second)
		defer func() { _ = sniffer.Close() }()
		ready := relayReadinessOf(sniffer)
		if ready == nil {
			t.Fatal("a ConnSniffer over TCP must have a readiness")
		}
		if !ready.pending() {
			t.Fatal("readiness is not pending before sniffing completes")
		}

		hello := phase0TLSClientHello
		if _, err := client.Write(hello); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sniffer.SniffTcp(); err != nil {
			t.Fatalf("SniffTcp: %v", err)
		}
		// The socket bytes now live in the sniffer's buffer; the socket alone
		// would look empty, so the readiness must still report pending.
		if !ready.pending() {
			t.Fatal("readiness parked while the sniffer held buffered bytes")
		}
		if got := sniffer.TakeRelayPrefix(); !bytes.Equal(got, hello) {
			t.Fatalf("TakeRelayPrefix() = %q, want the ClientHello", got)
		}
		if ready.pending() {
			t.Fatal("readiness still reports pending after the relay took the sniff bytes")
		}

		if _, err := client.Write([]byte("after-sniff")); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for !ready.pending() {
			if time.Now().After(deadline) {
				t.Fatal("new socket bytes never became pending after pass-through")
			}
			time.Sleep(time.Millisecond)
		}
	})

	t.Run("buffered sniff timeout", func(t *testing.T) {
		client, server := tcpPair(t)
		sniffer := sniffing.NewConnSniffer(server, 100*time.Millisecond)
		defer func() { _ = sniffer.Close() }()
		ready := relayReadinessOf(sniffer)
		if ready == nil {
			t.Fatal("a ConnSniffer over TCP must have a readiness")
		}

		if _, err := client.Write([]byte("GET / HTTP/1.1\r\nHost: ")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sniffer.SniffTcp(); err == nil {
			t.Fatal("sniff unexpectedly succeeded")
		}
		if !ready.pending() {
			t.Fatal("readiness parked while the sniffer held timed-out sniff bytes")
		}
		_ = sniffer.TakeRelayPrefix()
		// The sniff deadline belongs to the sniff phase: once the buffered
		// bytes are taken, the direction must be idle rather than pending.
		if ready.pending() {
			t.Fatal("sniff deadline is still pending after the sniff phase ended")
		}
	})
}
