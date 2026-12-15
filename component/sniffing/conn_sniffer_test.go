package sniffing

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

// splitReader feeds a TLS ClientHello in two fragments: the first read round
// returns only half of the payload (forcing ErrNeedMore), the second returns
// the remainder.
type splitReader struct {
	data []byte
	gave int
}

func (r *splitReader) Read(p []byte) (int, error) {
	if r.gave >= len(r.data) {
		return 0, io.EOF
	}
	end := len(r.data) / 2
	if r.gave > 0 {
		end = len(r.data)
	}
	n := copy(p, r.data[r.gave:end])
	r.gave += n
	return n, nil
}

// TestSnifferDataReadyReopenAfterNeedMore guards the dataReady/Once pairing
// across multi-round stream sniffing. SniffTcp's loop reads fragment by
// fragment: readStreamOnce closes the current dataReady as soon as a round's
// data arrives, then ErrNeedMore (incomplete TLS record) installs a fresh
// dataReady channel. The fresh channel's Once must be reset too, otherwise
// closeDataReady never closes it and TakeRelayPrefix logs an
// abnormal-sniff-state warning on every multi-round connection.
func TestSnifferDataReadyReopenAfterNeedMore(t *testing.T) {
	s := &Sniffer{}
	s.reset(true, &splitReader{data: tlsStreamWindowsOdinGame}, nil, nil, 2*time.Second)
	defer func() { _ = s.Close() }()

	// SniffTcp loops internally across both fragments and succeeds. After
	// the loop the current dataReady (the one rebuilt on ErrNeedMore) must
	// be closed; without the Once reset it stays open forever.
	domain, _, err := s.SniffTcp()
	if err != nil {
		t.Fatalf("multi-round sniff: unexpected error: %v", err)
	}
	if !strings.Contains(domain, "odin.game.daum.net") {
		t.Fatalf("sniffed domain %q, want odin.game.daum.net", domain)
	}

	select {
	case <-s.dataReady:
	default:
		t.Fatal("dataReady not closed after multi-round sniffing: TakeRelayPrefix would warn and skip")
	}
}

// TestTakeRelayPrefixSingleRound verifies the normal single-read path still
// closes dataReady before TakeRelayPrefix runs, and that the relay prefix
// carries the full buffered payload.
func TestTakeRelayPrefixSingleRound(t *testing.T) {
	hook := test.NewGlobal()
	defer hook.Reset()

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	sniffer := NewConnSniffer(server, 2*time.Second)
	hello := tlsCurlIpsb
	go func() {
		_, _ = client.Write(hello)
	}()
	domain, _, err := sniffer.SniffTcp()
	if err != nil {
		t.Fatalf("sniff error: %v", err)
	}
	if !strings.Contains(domain, "ip.sb") {
		t.Fatalf("sniffed domain %q, want ip.sb", domain)
	}
	if got := sniffer.TakeRelayPrefix(); len(got) != len(hello) {
		t.Fatalf("TakeRelayPrefix returned %d bytes, want %d (full ClientHello)", len(got), len(hello))
	}
	for _, entry := range hook.AllEntries() {
		if entry.Level == logrus.WarnLevel && strings.Contains(entry.Message, "TakeRelayPrefix") {
			t.Fatalf("unexpected TakeRelayPrefix warning: %s", entry.Message)
		}
	}
}

// TestConnSnifferReadAfterSniffTimeoutPassesThrough reproduces the relay
// contract after a sniff timeout: the buffered sniff prefix is returned once
// without the stale deadline, and later reads reach the real stream.
func TestConnSnifferReadAfterSniffTimeoutPassesThrough(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	sniffer := NewConnSniffer(server, 100*time.Millisecond)
	defer func() { _ = sniffer.Close() }()

	prefix := []byte("GET / HTTP/1.1\r\nHost: ")
	rest := []byte("example.com\r\n\r\n")
	written := make(chan error, 1)
	go func() {
		_, err := client.Write(prefix)
		written <- err
	}()

	_, _, err := sniffer.SniffTcp()
	if err == nil {
		t.Fatal("sniff unexpectedly succeeded")
	}
	if !IsSniffingError(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("sniff err = %v, want a sniff deadline error", err)
	}
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("write prefix: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("client write of prefix did not finish")
	}

	buf := make([]byte, len(prefix))
	n, err := sniffer.Read(buf)
	if err != nil {
		t.Fatalf("read buffered prefix: err = %v, want nil (no stale sniff timeout)", err)
	}
	if string(buf[:n]) != string(prefix) {
		t.Fatalf("read buffered prefix = %q, want %q", buf[:n], prefix)
	}

	go func() {
		_, err := client.Write(rest)
		written <- err
	}()
	buf = make([]byte, len(rest))
	n, err = sniffer.Read(buf)
	if err != nil {
		t.Fatalf("read relay data: err = %v, want nil", err)
	}
	if string(buf[:n]) != string(rest) {
		t.Fatalf("read relay data = %q, want %q", buf[:n], rest)
	}
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("write rest: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("client write of rest did not finish")
	}
}

// terminalErrConn serves one sniff prefix and then a terminal read error.
type terminalErrConn struct {
	prefix []byte
	err    error
	served bool
}

func (c *terminalErrConn) Read(p []byte) (int, error) {
	if !c.served {
		c.served = true
		return copy(p, c.prefix), nil
	}
	return 0, c.err
}
func (c *terminalErrConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *terminalErrConn) Close() error                     { return nil }
func (c *terminalErrConn) LocalAddr() net.Addr              { return nil }
func (c *terminalErrConn) RemoteAddr() net.Addr             { return nil }
func (c *terminalErrConn) SetDeadline(time.Time) error      { return nil }
func (c *terminalErrConn) SetReadDeadline(time.Time) error  { return nil }
func (c *terminalErrConn) SetWriteDeadline(time.Time) error { return nil }

// TestConnSnifferReadPropagatesTerminalUnderlyingError pins the other half of
// the relay contract: a real terminal read error seen while sniffing is still
// delivered, after the buffered sniff bytes and not as a stale deadline.
func TestConnSnifferReadPropagatesTerminalUnderlyingError(t *testing.T) {
	errBoom := errors.New("terminal read failure")
	conn := &terminalErrConn{prefix: tlsStreamWindowsOdinGame[:10], err: errBoom}
	sniffer := NewConnSniffer(conn, time.Second)
	defer func() { _ = sniffer.Close() }()

	_, _, err := sniffer.SniffTcp()
	if !errors.Is(err, errBoom) {
		t.Fatalf("sniff err = %v, want %v", err, errBoom)
	}

	buf := make([]byte, len(conn.prefix))
	n, err := sniffer.Read(buf)
	if err != nil {
		t.Fatalf("read buffered prefix: err = %v, want nil before the terminal error", err)
	}
	if n != len(conn.prefix) {
		t.Fatalf("read buffered prefix = %d bytes, want %d", n, len(conn.prefix))
	}
	if _, err := sniffer.Read(buf); !errors.Is(err, errBoom) {
		t.Fatalf("relay read err = %v, want terminal %v", err, errBoom)
	}
}
