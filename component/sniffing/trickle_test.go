/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"net"
	"testing"
	"time"
)

// segmentedConn hands out one segment per Read, like a socket whose peer
// trickles a few bytes at a time, then reports a clean FIN as (0, nil).
type segmentedConn struct {
	segments [][]byte
	next     int
}

func (c *segmentedConn) Read(p []byte) (int, error) {
	if c.next >= len(c.segments) {
		return 0, nil
	}
	n := copy(p, c.segments[c.next])
	c.next++
	return n, nil
}
func (c *segmentedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *segmentedConn) Close() error                     { return nil }
func (c *segmentedConn) LocalAddr() net.Addr              { return nil }
func (c *segmentedConn) RemoteAddr() net.Addr             { return nil }
func (c *segmentedConn) SetDeadline(time.Time) error      { return nil }
func (c *segmentedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *segmentedConn) SetWriteDeadline(time.Time) error { return nil }

func sniffSegments(segments ...[]byte) (string, error) {
	sniffer := NewStreamSniffer(&segmentedConn{segments: segments}, 2*time.Second)
	defer func() { _ = sniffer.Close() }()
	d, _, err := sniffer.SniffTcp()
	return d, err
}

// TestStreamSniffSurvivesTrickledPrefix covers reads that leave the sniffer
// with less than a TLS record header, or with a request line whose space has
// not arrived. While the bytes spell the start of TLS or HTTP, the sniff waits
// for the next read instead of ending as not applicable.
func TestStreamSniffSurvivesTrickledPrefix(t *testing.T) {
	hello := tlsStreamWindowsOdinGame
	cases := []struct {
		name     string
		segments [][]byte
		want     string
	}{
		{"tls header split 3+1", [][]byte{hello[:3], hello[3:4], hello[4:]}, "odin.game.daum.net"},
		{"tls header split 1+1+3", [][]byte{hello[:1], hello[1:2], hello[2:5], hello[5:]}, "odin.game.daum.net"},
		{"http method then its space", [][]byte{[]byte("GET"), []byte(" / HTTP/1.1\r\nHost: example.org\r\n\r\n")}, "example.org"},
		{"http method split", [][]byte{[]byte("PO"), []byte("ST / HTTP/1.1\r\nHost: example.org\r\n\r\n")}, "example.org"},
	}
	for _, tc := range cases {
		if d, err := sniffSegments(tc.segments...); err != nil || d != tc.want {
			t.Errorf("%s: sniff = (%q, %v), want (%q, nil)", tc.name, d, err, tc.want)
		}
	}
}

// TestStreamSniffStillRejectsForeignPrefix: a prefix that spells the start of
// neither TLS nor HTTP ends the sniff at once; waiting cannot turn it into
// either.
func TestStreamSniffStillRejectsForeignPrefix(t *testing.T) {
	for _, prefix := range [][]byte{{0x00, 0x01, 0x02}, {0x17, 0x03}, []byte("GE\x00")} {
		if _, err := sniffSegments(prefix); !errors.Is(err, ErrNotApplicable) {
			t.Errorf("prefix %x: err = %v, want ErrNotApplicable", prefix, err)
		}
	}
}

// TestStreamSniffEndsAtFinWhileWaitingForPrefix: a peer that sends the start
// of a record header and closes cannot complete it. The sniff must end at the
// FIN instead of waiting out the deadline.
func TestStreamSniffEndsAtFinWhileWaitingForPrefix(t *testing.T) {
	start := time.Now()
	if _, err := sniffSegments([]byte{0x16, 0x03}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound on a clean FIN behind a record-header prefix", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("sniff took %v; it must end at the FIN", elapsed)
	}
}

// TestPacketSniffKeepsShortPrefixNotApplicable: a packet cannot grow, so the
// same prefixes stay not applicable there.
func TestPacketSniffKeepsShortPrefixNotApplicable(t *testing.T) {
	if _, err := NewPacketSniffer([]byte{0x16, 0x03}, time.Second).SniffTls(); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("SniffTls on a two-byte packet: err = %v, want ErrNotApplicable", err)
	}
	if _, err := NewPacketSniffer([]byte("GET"), time.Second).SniffHttp(); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("SniffHttp on a packet without the method's space: err = %v, want ErrNotApplicable", err)
	}
}
