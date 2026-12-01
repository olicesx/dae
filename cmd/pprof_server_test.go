/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// freeLoopbackPort reserves a loopback port and releases it, so a test can
// bind that port explicitly right after.
func freeLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Skipf("loopback listen unavailable: %v", err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	if err := l.Close(); err != nil {
		t.Fatalf("release probe listener: %v", err)
	}
	return port
}

func pprofURL(port uint16) string {
	return "http://localhost:" + strconv.Itoa(int(port)) + "/debug/pprof/"
}

// TestPprofServerStartsAndStops pins the contract the reload path depends on:
// the listener exists as soon as startPprofServer returns, and stopPprofServer
// releases both the server slot and the port.
func TestPprofServerStartsAndStops(t *testing.T) {
	port := freeLoopbackPort(t)

	server, err := startPprofServer(port)
	if err != nil {
		t.Fatalf("startPprofServer: %v", err)
	}
	t.Cleanup(func() { stopPprofServer(&server) })
	checkPprofResponse(t, port)

	stopPprofServer(&server)
	if server != nil {
		t.Fatal("stopPprofServer left a non-nil server in the slot")
	}

	checkPprofPortReleased(t, port)
}

// TestPprofServerReportsBindFailure covers the defect that made a reloaded
// pprof_port silently unreachable: the bind error used to be dropped inside a
// bare goroutine.
func TestPprofServerReportsBindFailure(t *testing.T) {
	port := freeLoopbackPort(t)
	holder, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		t.Skipf("could not hold port %d: %v", port, err)
	}
	defer func() { _ = holder.Close() }()

	server, err := startPprofServer(port)
	if err == nil {
		stopPprofServer(&server)
		t.Fatal("startPprofServer succeeded on an occupied port")
	}
	if server != nil {
		t.Fatal("startPprofServer returned a server alongside an error")
	}
}

func TestRefreshPprofServer(t *testing.T) {
	var server *http.Server
	t.Cleanup(func() { stopPprofServer(&server) })
	first := freeLoopbackPort(t)
	if err := refreshPprofServer(&server, first); err != nil {
		t.Fatal(err)
	}
	checkPprofResponse(t, first)

	original := server
	if err := refreshPprofServer(&server, first); err != nil {
		t.Fatal(err)
	}
	if server != original {
		t.Fatal("refresh with the same port replaced the listener")
	}

	holder, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	second := uint16(holder.Addr().(*net.TCPAddr).Port)
	if err := refreshPprofServer(&server, second); err == nil {
		t.Fatal("refresh succeeded on an occupied port")
	}
	if server != original {
		t.Fatal("failed refresh replaced the original listener")
	}
	checkPprofResponse(t, first)

	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := refreshPprofServer(&server, second); err != nil {
		t.Fatal(err)
	}
	checkPprofResponse(t, second)
	checkPprofPortReleased(t, first)

	if err := refreshPprofServer(&server, 0); err != nil {
		t.Fatal(err)
	}
	if server != nil {
		t.Fatal("disabling pprof left a server in the slot")
	}
	checkPprofPortReleased(t, second)
}

func checkPprofResponse(t *testing.T, port uint16) {
	t.Helper()
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(pprofURL(port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pprof status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func checkPprofPortReleased(t *testing.T, port uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", pprofAddress(port))
	if err != nil {
		t.Fatalf("port %d still bound: %v", port, err)
	}
	_ = listener.Close()
}
