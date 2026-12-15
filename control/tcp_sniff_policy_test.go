/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	"github.com/daeuniverse/dae/component/sniffing"
)

// TestTcpSniffGateHTTPMethodsComeFromSniffing pins the single source of truth
// for HTTP request-line methods: every method the sniffer recognizes must pass
// the TCP sniff gate, and the gate must not carry any HTTP method of its own.
func TestTcpSniffGateHTTPMethodsComeFromSniffing(t *testing.T) {
	const h2Preface = "PRI * HTTP/2.0"
	methods := sniffing.HTTPMethodPrefixes()
	if len(methods) == 0 {
		t.Fatal("sniffing exposes no HTTP method prefixes")
	}

	expected := make(map[string]bool, len(methods))
	for _, prefix := range methods {
		if len(prefix) < 2 || prefix[len(prefix)-1] != ' ' {
			t.Fatalf("sniffing HTTP method prefix %q must end with a space", prefix)
		}
		expected[string(prefix)] = true
		method := prefix[:len(prefix)-1]
		// The gate must recognize the full method+space, the bare method, and
		// a partial prefix so a method cannot be missed while bytes trickle in.
		for _, probe := range [][]byte{method, prefix, prefix[:1], method[:len(method)-1]} {
			if !isLikelyHttpOrTLSPrefix(probe) {
				t.Errorf("gate rejected sniffing HTTP method %q probe %q", method, probe)
			}
		}
	}

	seen := make(map[string]int, len(httpLikePrefixes))
	for _, prefix := range httpLikePrefixes {
		seen[string(prefix)]++
		if string(prefix) == h2Preface {
			continue
		}
		if !expected[string(prefix)] {
			t.Errorf("gate has HTTP prefix %q not present in sniffing's method table", prefix)
		}
	}
	for prefix := range expected {
		if seen[prefix] != 1 {
			t.Errorf("gate has %d copies of sniffing HTTP prefix %q, want 1", seen[prefix], prefix)
		}
	}
	if seen[h2Preface] != 1 {
		t.Errorf("gate has %d HTTP/2 prefaces, want 1", seen[h2Preface])
	}
	if len(httpLikePrefixes) != len(methods)+1 {
		t.Errorf("gate has %d HTTP prefixes, want %d method prefixes plus the HTTP/2 preface", len(httpLikePrefixes), len(methods))
	}
}

// TestTcpSniffGateKeepsTLSBehavior pins the TLS record branch and the HTTP/2
// preface that are gate-local rather than part of the HTTP method table.
func TestTcpSniffGateKeepsTLSBehavior(t *testing.T) {
	for _, probe := range [][]byte{
		{0x16},
		{0x16, 0x03, 0x01},
		[]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
	} {
		if !isLikelyHttpOrTLSPrefix(probe) {
			t.Errorf("gate rejected %q", probe)
		}
	}
	for _, probe := range [][]byte{{0x17, 0x03}, []byte("GE\x00")} {
		if isLikelyHttpOrTLSPrefix(probe) {
			t.Errorf("gate accepted non-HTTP/TLS prefix %q", probe)
		}
	}
}
